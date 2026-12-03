<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Installer;

use RuntimeException;

/* One installation, front to back: partition, install packages, configure the target, make it bootable, release the disks. */
final class Installation {
	private ?PlanRunner $used = null;

	public function __construct(private readonly InstallConfiguration $configuration, private readonly StorageRequest $storage,
		private readonly string $root = '/mnt', private readonly ?PlanRunner $runner = null, private readonly string $configDirectory = '/tmp/fs-repos',
		private readonly string $mediaKey = PackageInstaller::MEDIA_KEY, private readonly string $buildFile = self::BUILD_FILE) {}

	/** The build ID of the installer medium (build/guest/iso.sh writes it from FREESENSE_BUILD_ID). */
	public const string BUILD_FILE = '/etc/freesense-build';

	/**
	 * The version the installed system reports: the build ID of the medium (2.0.0-dev.20261202.28), so the dashboard and the
	 * System Update page name the build it came from. A medium without one (a lab image) leaves the default.
	 */
	private function version(): string {
		$text = is_file($this->buildFile) ? trim((string)file_get_contents($this->buildFile, length: 64)) : '';
		return preg_match('/\A\d+\.\d+\.\d+-dev\.\d{8}\.\d+\z/D', $text) === 1 ? $text : TargetConfiguration::DEFAULT_VERSION;
	}

	private function packageInstaller(): PackageInstaller {
		return new PackageInstaller($this->root, $this->configuration->repository, $this->configuration->packages, configDirectory: $this->configDirectory,
			fingerprint: $this->configuration->fingerprint,
			publicKey: PackageInstaller::mediaKey($this->configuration->repository, $this->configuration->fingerprint, $this->mediaKey));
	}

	/** How many steps run() reports, for a progress bar. */
	public function stepCount(): int {
		$plan = $this->plan();
		$packages = $this->packageInstaller();
		$target = new TargetConfiguration($plan, $this->configuration->settings, $this->configuration->adminHash, $this->storage->firmware,
			$this->configuration->console, $this->version(), restoreXml: $this->configuration->restoreXml, restoreOriginal: $this->configuration->restoreOriginal);
		return count($plan->prepare) + count($packages->steps()) + count($target->steps($this->root)) + count($plan->finalize) + count($plan->teardown);
	}

	/** Every command that ran and what it printed, for the installer log. */
	public function log(): string {
		return $this->used?->log() ?? '';
	}

	public function plan(): StoragePlan {
		return StoragePlan::for($this->storage, $this->root);
	}

	/** @param ?callable(string): void $report receives progress lines */
	public function run(?callable $report = null): void {
		$plan = $this->plan();
		$runner = $this->runner ?? new PlanRunner(null, $report === null ? null : \Closure::fromCallable($report));
		$this->used = $runner;
		$packages = $this->packageInstaller();
		$target = new TargetConfiguration($plan, $this->configuration->settings, $this->configuration->adminHash, $this->storage->firmware,
			$this->configuration->console, $this->version(), restoreXml: $this->configuration->restoreXml, restoreOriginal: $this->configuration->restoreOriginal);
		$repositoryFiles = $packages->installedRepositoryFiles();
		try {
			$runner->run($plan->prepare);
			$this->repositoryFile($packages);
			$this->writeRepositoryFiles($repositoryFiles);
			$runner->run($packages->steps());
			$target->write($this->root, self::hostId());
			$runner->run($target->steps($this->root));
			$runner->run($plan->finalize);
		} catch (\Throwable $error) {
			// Leave the disks released so the administrator can try again, but report the first failure.
			try {
				$runner->run($plan->teardown);
			} catch (\Throwable) {
			}
			throw $error;
		}
		$runner->run($plan->teardown);
	}

	private function repositoryFile(PackageInstaller $packages): void {
		$path = $packages->configurationPath();
		if (!is_dir(dirname($path)) && !mkdir(dirname($path), 0700, true) && !is_dir(dirname($path))) {
			throw new RuntimeException('Cannot create the repository directory.');
		}
		$text = $packages->repositoryConfiguration();
		if (file_put_contents($path, $text) !== strlen($text)) {
			throw new RuntimeException('Cannot write the repository configuration.');
		}
	}

	private function writeRepositoryFiles(array $files): void {
		foreach ($files as $path => $content) {
			$target = $this->root . $path;
			if (!is_dir(dirname($target)) && !mkdir(dirname($target), 0755, true) && !is_dir(dirname($target))) {
				throw new RuntimeException('Cannot create the repository configuration directory.');
			}
			if (file_put_contents($target, $content) !== strlen($content)) {
				throw new RuntimeException('Cannot write an installed repository file.');
			}
		}
	}

	private static function hostId(): string {
		$bytes = random_bytes(16);
		$bytes[6] = chr((ord($bytes[6]) & 0x0f) | 0x40);
		$bytes[8] = chr((ord($bytes[8]) & 0x3f) | 0x80);
		return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($bytes), 4));
	}
}
