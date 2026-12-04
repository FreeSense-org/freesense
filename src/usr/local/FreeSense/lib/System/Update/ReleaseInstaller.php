<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

use Closure;
use FreeSense\System\BootEnvironments\AutomaticEnvironments;
use FreeSense\System\BootEnvironments\BootEnvironmentProperties;
use FreeSense\System\BootEnvironments\BootEnvironmentService;
use FreeSense\System\BootEnvironments\BootEnvironmentSettings;
use FreeSense\System\BootEnvironments\ChrootMounts;
use FreeSense\System\AtomicTextFile;
use FreeSense\System\Packages\PackageCatalog;
use RuntimeException;
use Throwable;

/**
 * The package transaction of a release. On ZFS (`stage`): clone the running boot environment, mount the clone, write the three
 * repository definitions (base, system, optional: the manifest's addresses, the one FreeSense pkg key, distinct names and
 * priorities) into the clone, run pkg inside it, unmount, mark it `health=pending` and activate it for the next boot only
 * (`bectl activate -t`). The first boot has to pass `BootHealthCheck`; until then the running system is untouched.
 *
 * pkg runs as `pkg -c <mounted clone>`: pkg forks, chroots into the clone and runs the install scripts there. `pkg --rootdir` runs
 * the scripts against the host root (found in the earlier ISO test), so it is not used. `ChrootMounts` provides devfs and the
 * local repository directories inside the chroot. On UFS (`installInPlace`, console recovery only) the same steps run against the
 * live root and cannot be rolled back.
 *
 * The steps: refresh the catalogues, install the two set packages (which pin the exact versions of the base and System layers and
 * so also move to an older release for a channel rollback), upgrade the rest (the Optional Packages), remove what nothing needs.
 */
final readonly class ReleaseInstaller {
	public const string MOUNT_ROOT = '/var/run/freesense/be-update';
	public const string REPOS_DIRECTORY = '/usr/local/etc/pkg/repos';
	public const string KEY = '/usr/share/keys/freesense/pkg.pub';
	public const array PRIORITIES = ['base' => 30, 'system' => 20, 'optional' => 10];
	public const array SETS = ['FreeSense-base-set', 'FreeSense-system-set'];
	public const string FAILED = 'The update could not be installed. The running system is unchanged.';
	public const string FAILED_IN_PLACE = 'The update could not be installed completely. Restore the system from a backup or reinstall if it no longer starts.';

	/**
	 * @param Closure(list<string>):int $runner runs a command with its output on the job log and returns its exit status
	 * @param Closure(string):void $say writes one progress line to the job log
	 * @param Closure():int $clock
	 */
	public function __construct(private BootEnvironmentService $service, private BootEnvironmentProperties $properties, private AutomaticEnvironments $automatic,
		private PackageCatalog $catalog, private Closure $runner, private Closure $say, private ChrootMounts $chroot, private UpdateState $state,
		private Closure $clock, private string $mountRoot = self::MOUNT_ROOT, private string $reposDirectory = self::REPOS_DIRECTORY) {}

	/**
	 * @param list<ReleaseLayer> $layers the layers to install, with the addresses pkg uses (local file addresses in a recovery)
	 * @param list<string> $localDirectories the directories behind `file://` layer addresses, mounted into the chroot
	 * @throws RuntimeException when the clone cannot be prepared or pkg fails; the running system is unchanged
	 */
	public function stage(ReleaseManifest $manifest, array $layers, BootEnvironmentSettings $settings, array $localDirectories = []): UpdateOutcome {
		$prepared = $this->automatic->prepare($settings);
		$name = $prepared['name'];
		foreach ($prepared['failed'] as $removed) {
			($this->say)(">>> Removed the boot environment $removed of an earlier update that failed.");
		}
		$directory = $this->mountRoot . '/' . $name;
		if (!is_dir($directory) && !@mkdir($directory, 0700, true) && !is_dir($directory)) {
			$this->abandon($name, $manifest, 'The mount point of the update boot environment cannot be created.');
			throw new RuntimeException(self::FAILED);
		}
		($this->say)(">>> Mounting boot environment $name at $directory");
		$status = 1;
		$mounted = [];
		try {
			$this->service->mount($name, $directory);
			try {
				$mounted = $this->chroot->attach($directory, $localDirectories);
				$this->writeRepositories($directory . $this->reposDirectory, $layers);
				$status = $this->packages($directory, $manifest);
				if ($status === 0) {
					$this->writeVersion($directory, $manifest);
				}
			} finally {
				$this->chroot->detach($mounted);
				($this->say)(">>> Unmounting boot environment $name");
				try {
					$this->service->unmount($name);
				} catch (RuntimeException) {
					$this->service->unmount($name, true);
				}
			}
		} catch (Throwable $error) {
			$status = 1;
			($this->say)('>>> ' . ($error instanceof RuntimeException ? $error->getMessage() : 'The update boot environment could not be prepared.'));
		} finally {
			@rmdir($directory);
		}
		if ($status !== 0) {
			$this->abandon($name, $manifest, "The package installation failed with exit status $status.");
			throw new RuntimeException(self::FAILED);
		}
		$this->properties->set($name, 'version', $manifest->id);
		$this->properties->set($name, 'health', 'pending');
		$this->service->activate($name, BootEnvironmentService::ACTIVATE_ONCE);
		$this->state->recordTrial(['boot_environment' => $name, 'release' => $manifest->id, 'created' => $manifest->created,
			'layers' => $this->digests($manifest), 'at' => ($this->clock)()]);
		($this->say)(">>> $name is used for the next boot only. Restart to finish the update; its first boot must pass the health check.");
		return new UpdateOutcome(UpdateOutcome::STAGED, $manifest->id, $name, $manifest->rebootRequired);
	}

	/**
	 * Install into the running system (no boot environments, console recovery after an explicit confirmation).
	 * @param list<ReleaseLayer> $layers
	 * @throws RuntimeException
	 */
	public function installInPlace(ReleaseManifest $manifest, array $layers): UpdateOutcome {
		$this->writeRepositories($this->reposDirectory, $layers);
		if ($this->packages('', $manifest) === 0) {
			$this->writeVersion('', $manifest);
		} else {
			$at = ($this->clock)();
			$this->state->update(static function (array $state) use ($manifest, $at): array {
				$state['last_failure'] = ['at' => $at, 'release' => $manifest->id, 'reason' => 'The in-place installation failed.'];
				return $state;
			});
			throw new RuntimeException(self::FAILED_IN_PLACE);
		}
		$this->state->update(fn(array $state): array => ['applied' => ['release' => $manifest->id, 'created' => $manifest->created, 'at' => ($this->clock)(),
			'layers' => $this->digests($manifest)], 'trial' => null, 'last_failure' => null] + $state);
		return new UpdateOutcome(UpdateOutcome::INSTALLED, $manifest->id, null, $manifest->rebootRequired);
	}

	/** The pkg steps; $root is the mounted clone, or '' for the running system. */
	private function packages(string $root, ReleaseManifest $manifest): int {
		$prefix = $root === '' ? [] : ['-c', $root];
		foreach ([['update', '-f'], ['install', '-y', '-U', ...self::SETS], ['upgrade', '-y', '-U'], ['autoremove', '-y']] as $step) {
			($this->say)('>>> pkg ' . $step[0] . ($root === '' ? '' : ' in ' . basename($root)) . ' for release ' . $manifest->id);
			$status = ($this->runner)($this->catalog->argv([...$prefix, ...$step], false));
			if ($status !== 0) {
				return $status;
			}
		}
		return 0;
	}

	/**
	 * The release id as the running build (`/etc/version`): no package owns the file, so the update writes it, atomically, into the
	 * clone (a rollback keeps the old environment's file) or the live root. Everything that reads the running build reads this file.
	 */
	private function writeVersion(string $root, ReleaseManifest $manifest): void {
		(new AtomicTextFile())->write($root . '/etc/version', $manifest->id . "
", 0644);
	}

	/**
	 * One definition file per layer. Other FreeSense repository files are removed first: after this the three layers are the only
	 * FreeSense repositories of that root, and every package comes from exactly one of them.
	 * @param list<ReleaseLayer> $layers
	 */
	private function writeRepositories(string $directory, array $layers): void {
		if (!is_dir($directory) && !@mkdir($directory, 0755, true) && !is_dir($directory)) {
			throw new RuntimeException('The repository definitions cannot be written.');
		}
		foreach (glob($directory . '/FreeSense*.conf') ?: [] as $old) {
			if (is_file($old) || is_link($old)) {
				unlink($old);
			}
		}
		foreach ($layers as $layer) {
			$conf = $layer->repositoryName() . ": {\n\turl: \"" . rtrim($layer->url, '/') . "\",\n\tmirror_type: \"none\",\n\tsignature_type: \"pubkey\",\n\tpubkey: \"" . self::KEY
				. "\",\n\tpriority: " . self::PRIORITIES[$layer->name] . ",\n\tenabled: yes\n}\n";
			if (file_put_contents($directory . '/' . $layer->repositoryName() . '.conf', $conf) !== strlen($conf)) {
				throw new RuntimeException('The repository definitions cannot be written.');
			}
		}
	}

	/** @return array<string,string> */
	private function digests(ReleaseManifest $manifest): array {
		return array_combine(ReleaseLayer::NAMES, array_map(static fn(ReleaseLayer $layer): string => $layer->digest, $manifest->layers()));
	}

	private function abandon(string $name, ReleaseManifest $manifest, string $reason): void {
		try {
			$this->properties->set($name, 'health', 'failed');
		} catch (Throwable) {
			// The clone then still reads "preparing"; the Boot Environments page shows that too.
		}
		try {
			$at = ($this->clock)();
			$this->state->update(static function (array $state) use ($manifest, $reason, $at): array {
				$state['last_failure'] = ['at' => $at, 'release' => $manifest->id, 'reason' => $reason];
				return $state;
			});
		} catch (Throwable) {
			// The job log has the reason.
		}
		($this->say)(">>> $reason The running system is unchanged; $name stays inactive.");
	}
}
