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
use FreeSense\System\Misc\ProxySettings;
use FreeSense\System\Packages\PackageCatalog;
use RuntimeException;

/**
 * The device updater for the signed release model (planning/update-formats.md, "Device interface").
 *
 * `check`: renew the trust metadata, read and verify the channel and its manifest, refuse what this device must not install
 * (an updater older than `minimum_updater`, layers that do not fit), and record the result in the state file. Expiry blocks an update,
 * never the running system.
 * `apply`: the boot-environment transaction (`ReleaseInstaller`), ZFS only. The method returns an outcome and never restarts; the
 * caller (the scheduler inside the policy window, or the operator) decides when. The health check after the restart commits or rolls back.
 * `recover`: the same transaction from a manifest file and local repository directories, for a broken updater or an offline device.
 */
final readonly class ReleaseUpdate {
	public const string BASE_URL = 'https://pkg2.freesense.org/';
	/** The one place that decides what a system without boot environments (UFS) may do: notify only, no automatic install. */
	public const string UFS_REFUSAL = 'Automatic update needs ZFS; use the console recovery or reinstall.';
	public const string BOOT_ENVIRONMENTS_OFF = 'Automatic boot environments are turned off in Boot Environments > Settings. Turn them on to update.';
	public const string WAITING = 'An update is installed and waits for a restart.';
	public const string CURRENT = 'This system already runs that release.';
	public const string TRUST_EXPIRED = 'The trust information has expired. Updates are blocked until it is renewed; the running system is not affected.';
	public const string UFS_CONFIRM = 'This system has no boot environments (UFS). A failed recovery cannot be rolled back. Confirm to continue.';
	public const string REPOSITORY_MISSING = 'A repository directory of the recovery set is missing or incomplete.';
	private const int MAX_FILE = 262144;

	public function __construct(private TrustStore $trust, private ReleaseChannel $channels, private UpdateState $state, private ReleaseDevice $device,
		private BootEnvironmentService $bootEnvironments, private ReleaseInstaller $installer, private SignatureVerifier $verifier, private Closure $clock) {}

	/** @param ?Closure(string):void $say progress lines for the job log; defaults to standard output */
	public static function standard(string $baseUrl = self::BASE_URL, ?Closure $say = null): self {
		$say ??= static function (string $line): void { fwrite(STDOUT, $line . "\n"); };
		$verifier = new SignatureVerifier();
		$fetcher = new CurlReleaseFetcher(proxy: ProxySettings::standard());
		$state = new UpdateState();
		$service = BootEnvironmentService::standard();
		$properties = BootEnvironmentProperties::standard();
		$clock = static fn(): int => time();
		$runner = static function (array $argv): int {
			$process = proc_open($argv, [0 => ['file', '/dev/null', 'r'], 1 => STDOUT, 2 => STDOUT], $pipes, '/', PackageCatalog::environment());
			if (!is_resource($process)) {
				throw new RuntimeException('pkg could not be started.');
			}
			return proc_close($process);
		};
		return new self(new TrustStore($fetcher, $verifier, $state, $baseUrl), new ReleaseChannel($fetcher, $verifier, $baseUrl), $state, ReleaseDevice::standard(),
			$service, new ReleaseInstaller($service, $properties, new AutomaticEnvironments($service, $properties, $clock), PackageCatalog::standard(), $runner, $say,
				ChrootMounts::standard(), $state, $clock), $verifier, $clock);
	}

	/** The `last_check` record of the state file, or null before the first check. @return ?array<string,mixed> */
	public function lastCheck(): ?array {
		$check = $this->state->read()['last_check'];
		return is_array($check) ? $check : null;
	}

	public function state(): UpdateState {
		return $this->state;
	}

	public function device(): ReleaseDevice {
		return $this->device;
	}

	/** Whether this system has boot environments (ZFS), the condition for `apply`. */
	public function hasBootEnvironments(): bool {
		return $this->bootEnvironments->environments() !== null;
	}

	/**
	 * Check the channel and record the result. A failure to read or verify is part of the result (`error`, `errorCode`), not an exception;
	 * only an unreadable state file throws, because the sequence floor must not reset.
	 * @throws UpdateRefused (state)
	 */
	public function check(string $channel): ReleaseCheck {
		$now = ($this->clock)();
		$current = $this->device->buildId;
		try {
			$trust = $this->trust->refresh($now);
			if ($trust->expired($now)) {
				throw new UpdateRefused(self::TRUST_EXPIRED, UpdateRefused::EXPIRED);
			}
			$release = $this->channels->read($channel, $trust, $this->state->highestSequence($channel), $now);
		} catch (UpdateRefused $error) {
			if ($error->reason === UpdateRefused::STATE) {
				throw $error;
			}
			return $this->record(new ReleaseCheck($now, $channel, $current, null, error: $error->getMessage(), errorCode: $error->reason));
		}
		$this->state->recordSequence($channel, $release->sequence);
		$refusals = $release->manifest->refusals($this->device->updaterVersion);
		$applied = $this->state->read()['applied'];
		return $this->record(new ReleaseCheck($now, $channel, $current, $release, $refusals, upToDate: $current !== null && $current === $release->id(),
			updaterTooOld: in_array(ReleaseManifest::REFUSE_UPDATER, $refusals, true),
			rollback: is_array($applied) && is_int($applied['created'] ?? null) && $release->manifest->created < $applied['created']));
	}

	private function record(ReleaseCheck $check): ReleaseCheck {
		$this->state->recordCheck($check->toState());
		return $check;
	}

	/**
	 * Install a verified release into a new boot environment, set for the next boot only. Does not restart.
	 * @throws UpdateRefused when this device must not install it (no ZFS, minimums, a lower sequence, an update already waiting)
	 * @throws RuntimeException when the installation fails; the running system is unchanged
	 */
	public function apply(Release $release, BootEnvironmentSettings $settings = new BootEnvironmentSettings()): UpdateOutcome {
		$this->requireBootEnvironments($settings);
		$this->requireInstallable($release->manifest);
		if ($this->state->read()['trial'] !== null) {
			throw new UpdateRefused(self::WAITING, UpdateRefused::STATE);
		}
		if ($release->id() === $this->device->buildId) {
			throw new UpdateRefused(self::CURRENT, UpdateRefused::MANIFEST);
		}
		if ($release->sequence < $this->state->highestSequence($release->channel)) {
			throw new UpdateRefused('The channel went back to an older revision than this system has seen. The update is refused.', UpdateRefused::SEQUENCE);
		}
		return $this->installer->stage($release->manifest, $release->manifest->layers(), $settings);
	}

	/**
	 * Apply a release from a manifest file and local repository directories. The manifest's signature (`<manifest>.sig`) must verify
	 * against a trusted signing key of the trust metadata on this device. An expired trust copy does not block it: the operator asked for
	 * this at the console, usually because the device was offline for a long time. No channel sequence is involved.
	 * @param array<string,string> $directories layer name => directory holding the repository (`packagesite.pkg`); a missing layer defaults to a
	 *        directory of that name beside the manifest
	 * @param bool $withoutRollback the operator confirmed a UFS installation that cannot be rolled back
	 * @throws UfsConfirmationRequired|UpdateRefused|RuntimeException
	 */
	public function recover(string $manifestPath, array $directories = [], bool $withoutRollback = false, BootEnvironmentSettings $settings = new BootEnvironmentSettings()): UpdateOutcome {
		$json = self::readFile($manifestPath);
		$signature = self::readFile($manifestPath . '.sig');
		$trust = $this->trust->load();
		$signed = false;
		foreach ($trust->keysFor(['signing']) as $key) {
			$signed = $signed || $this->verifier->verify($json, $signature, $key->public);
		}
		if (!$signed) {
			throw new UpdateRefused('The release information is not signed by a trusted key.', UpdateRefused::SIGNATURE);
		}
		$manifest = ReleaseManifest::parse($json);
		$this->requireInstallable($manifest);
		$layers = [];
		$local = [];
		foreach ($manifest->layers() as $layer) {
			$directory = realpath($directories[$layer->name] ?? dirname($manifestPath) . '/' . $layer->name);
			if ($directory === false || !is_dir($directory) || !is_file($directory . '/packagesite.pkg') && !is_file($directory . '/packagesite.txz')) {
				throw new UpdateRefused(self::REPOSITORY_MISSING, UpdateRefused::MANIFEST);
			}
			$directory = str_replace('\\', '/', $directory);
			$local[] = $directory;
			$layers[] = $layer->withUrl('file://' . $directory . '/');
		}
		if (!$this->hasBootEnvironments()) {
			if (!$withoutRollback) {
				throw new UfsConfirmationRequired(self::UFS_CONFIRM);
			}
			return $this->installer->installInPlace($manifest, $layers);
		}
		$this->requireBootEnvironments($settings);
		return $this->installer->stage($manifest, $layers, $settings, $local);
	}

	/** Boot environments are the only way `apply` installs. This is the single place that refuses without them. @throws UpdateRefused */
	private function requireBootEnvironments(BootEnvironmentSettings $settings): void {
		if (!$this->hasBootEnvironments()) {
			throw new UpdateRefused(self::UFS_REFUSAL, UpdateRefused::ZFS);
		}
		if (!$settings->enabled) {
			throw new UpdateRefused(self::BOOT_ENVIRONMENTS_OFF, UpdateRefused::ZFS);
		}
	}

	/** @throws UpdateRefused */
	private function requireInstallable(ReleaseManifest $manifest): void {
		$refusals = $manifest->refusals($this->device->updaterVersion);
		if ($refusals !== []) {
			throw new UpdateRefused($refusals[0], $refusals[0] === ReleaseManifest::REFUSE_UPDATER ? UpdateRefused::MINIMUM : UpdateRefused::ABI);
		}
	}

	/** @throws UpdateRefused */
	private static function readFile(string $path): string {
		$text = is_file($path) && !is_link($path) ? file_get_contents($path, length: self::MAX_FILE + 1) : false;
		if (!is_string($text) || strlen($text) > self::MAX_FILE) {
			throw new UpdateRefused('A file of the recovery set cannot be read.', UpdateRefused::MANIFEST);
		}
		return $text;
	}
}
