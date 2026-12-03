<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

use Closure;
use DomainException;
use FreeSense\System\BootEnvironments\BootEnvironmentService;
use FreeSense\System\BootEnvironments\BootEnvironmentSettings;
use FreeSense\System\CommandOutput;
use FreeSense\System\Packages\PackageJob;
use RuntimeException;

/**
 * System > Update > System Update and the console update screen: the read model of the last check (from the state file the release
 * updater keeps, no network) and the two background jobs, "check" and "install" (`freesense-update check|apply <channel>` run as the one
 * package job, shared with the Package Manager so the two never run together). The channel comes from the update policy. Installing
 * needs boot environments (ZFS) and the Boot Environments setting that creates them; the refusal for a system without them is
 * `ReleaseUpdate::UFS_REFUSAL`. The check never changes the running system; install stages a new boot environment for the next boot
 * only, and the restart is a separate action.
 */
final readonly class SystemUpdate {
	/** The System package: the updater's own package (its version is the device's updater version). */
	public const string PACKAGE = 'FreeSense-system';
	public const string TOOL = '/usr/local/sbin/freesense-update';
	public const string SHUTDOWN = '/sbin/shutdown';
	public const string OPERATION_CHECK = 'system-check';
	public const string OPERATION_UPDATE = 'system-update';
	public const string NOT_OFFERED = 'No release is offered. Check for updates first.';

	/** @param Closure(list<string>,int,?array<string,string>):CommandOutput $command */
	public function __construct(private Closure $command, private PackageJob $job, private UpdateState $state, private BootEnvironmentService $bootEnvironments,
		private UpdateChannelCatalog $channels) {}

	public static function standard(): self {
		return new self(CommandOutput::read(...), PackageJob::standard(), new UpdateState(), BootEnvironmentService::standard(), UpdateChannelCatalog::standard());
	}

	public function job(): PackageJob {
		return $this->job;
	}

	/**
	 * The read model of the page and the console.
	 * @return array<string,mixed>
	 */
	public function state(UpdateSettings $settings): array {
		$channel = $settings->policy->channel;
		$stored = $this->state->read();
		$check = is_array($stored['last_check']) ? $stored['last_check'] : [];
		$offered = is_array($check['offered'] ?? null) ? $check['offered'] : null;
		$refusals = array_values(array_filter(is_array($check['refusals'] ?? null) ? $check['refusals'] : [], is_string(...)));
		$error = is_string($check['error'] ?? null) ? $check['error'] : null;
		$trial = is_array($stored['trial']) ? $stored['trial'] : null;
		$failure = is_array($stored['last_failure']) ? $stored['last_failure'] : null;
		$zfs = $this->bootEnvironments->environments() !== null;
		$upToDate = ($check['up_to_date'] ?? false) === true;
		$reasons = [...$refusals, ...($error === null ? [] : [$error])];
		$data = ['channel' => $channel->value, 'channelLabel' => $channel->label(), 'channelOffered' => $this->channels->offers($channel),
			'checkDisabled' => $settings->policy->checkDisabled(), 'installedVersion' => $this->channels->version(),
			'availableVersion' => $offered === null ? null : (string)$offered['id'], 'checkedAt' => is_int($check['at'] ?? null) ? $check['at'] : null,
			'zfs' => $zfs, 'rebootRequired' => $trial !== null, 'status' => $this->job->status(), 'reasons' => $reasons, 'upToDate' => $upToDate,
			'notes' => $offered === null || $upToDate ? [] : array_values(array_filter($offered['changes'] ?? [], is_string(...))),
			'security' => $offered !== null && ($offered['security'] ?? false) === true, 'rebootAfter' => $offered !== null && ($offered['reboot_required'] ?? false) === true,
			'rollback' => ($check['rollback'] ?? false) === true, 'updaterTooOld' => ($check['updater_too_old'] ?? false) === true,
			'release' => $offered === null ? null : ['id' => (string)$offered['id'], 'layers' => array_map(static fn(string $name, mixed $digest): array =>
				['name' => $name, 'digest' => is_string($digest) ? $digest : ''], array_keys($offered['layers'] ?? []), array_values($offered['layers'] ?? []))],
			'trial' => $trial === null ? null : ['release' => (string)($trial['release'] ?? ''), 'bootEnvironment' => (string)($trial['boot_environment'] ?? '')],
			'failure' => $failure === null ? null : ['at' => (int)($failure['at'] ?? 0), 'release' => (string)($failure['release'] ?? ''), 'reason' => (string)($failure['reason'] ?? '')],
			'installable' => false];
		$data['installable'] = $offered !== null && !$upToDate && $reasons === [] && $trial === null && $zfs;
		return $data;
	}

	/**
	 * The dashboard notice: null when the check is disabled, otherwise whether the last check found a release to install.
	 * @return array{available:bool,version:?string}|null
	 */
	public function dashboardNotice(UpdateSettings $settings): ?array {
		if ($settings->policy->checkDisabled()) {
			return null;
		}
		$versions = $this->catalogVersions();
		return ['available' => $versions['offered'] !== null && $versions['offered'] !== $versions['installed'], 'version' => $versions['offered']];
	}

	/** The running build and the release the last check offered (null when it found none or refused it). @return array{installed:?string,offered:?string} */
	public function catalogVersions(): array {
		$check = $this->state->read()['last_check'];
		$offered = is_array($check) && is_array($check['offered'] ?? null) && ($check['refusals'] ?? []) === [] && ($check['up_to_date'] ?? false) !== true
			? (string)$check['offered']['id'] : null;
		return ['installed' => $this->channels->version(), 'offered' => $offered];
	}

	/** What an install would do, as the fleet inventory reports it: the layers that change, whether the system can roll back, whether it restarts. */
	public function planSummary(UpdateSettings $settings, BootEnvironmentSettings $recovery): ?array {
		if ($settings->policy->checkDisabled()) {
			return null;
		}
		$state = $this->state($settings);
		if ($state['release'] === null) {
			return null;
		}
		$zfs = $state['zfs'];
		$layers = $state['upToDate'] ? 0 : count($state['release']['layers']);
		return ['install' => 0, 'change' => $layers, 'remove' => 0, 'downgrade' => $state['rollback'], 'removesSystem' => false,
			'channelOffered' => $state['channelOffered'], 'bootEnvironment' => $zfs && $recovery->enabled, 'automaticRollback' => $zfs && $recovery->enabled && $recovery->automaticRollback,
			'reboot' => $layers > 0];
	}

	/**
	 * Start the check (the background job). Reading and verifying the channel is the job's work; the page polls its state.
	 * @return string the job id
	 * @throws DomainException|RuntimeException
	 */
	public function check(UpdateSettings $settings): string {
		return $this->job->start([self::TOOL, 'check', $settings->policy->channel->value], ['operation' => self::OPERATION_CHECK, 'package' => '', 'repository' => '']);
	}

	/**
	 * Start installing the release the last check offered into a new boot environment (the background job).
	 * @return array{job:string,bootEnvironment:?string}
	 * @throws DomainException|RuntimeException
	 */
	public function start(UpdateSettings $settings, BootEnvironmentSettings $environments): array {
		$channel = $settings->policy->channel;
		if (!$this->channels->offers($channel)) {
			throw new DomainException(UpdateSettings::ERROR_CHANNEL);
		}
		if ($this->job->status()['state'] === 'running') {
			throw new DomainException('Another package operation is still running.');
		}
		$state = $this->state($settings);
		match (true) {
			$state['release'] === null || $state['upToDate'] || $state['reasons'] !== [] => throw new DomainException($state['reasons'][0] ?? self::NOT_OFFERED),
			$state['trial'] !== null => throw new DomainException(ReleaseUpdate::WAITING),
			!$state['zfs'] => throw new DomainException(ReleaseUpdate::UFS_REFUSAL),
			!$environments->enabled => throw new DomainException(ReleaseUpdate::BOOT_ENVIRONMENTS_OFF),
			default => null,
		};
		$id = $this->job->start([self::TOOL, 'apply', $channel->value], ['operation' => self::OPERATION_UPDATE, 'package' => '', 'repository' => '', 'reboot' => true,
			'bootEnvironment' => null]);
		return ['job' => $id, 'bootEnvironment' => null];
	}

	/**
	 * Start the recovery install of a release from a manifest file beside its repositories (console recovery, background job). A system
	 * without boot environments needs the explicit confirmation, because nothing can roll it back.
	 * @return string the job id
	 * @throws UfsConfirmationRequired|DomainException|RuntimeException
	 */
	public function recover(string $manifest, bool $withoutRollback): string {
		if (preg_match('#\A/[A-Za-z0-9/._-]{1,200}\z#', $manifest) !== 1 || str_contains($manifest, '..')) {
			throw new DomainException('Enter the manifest as an absolute path of plain characters.');
		}
		if (!is_file($manifest) || !is_file($manifest . '.sig')) {
			throw new DomainException('The manifest file and its .sig file must exist.');
		}
		$zfs = $this->bootEnvironments->environments() !== null;
		if (!$zfs && !$withoutRollback) {
			throw new UfsConfirmationRequired(ReleaseUpdate::UFS_CONFIRM);
		}
		return $this->job->start([self::TOOL, 'recover', $manifest, ...($zfs ? [] : ['--no-rollback'])],
			['operation' => self::OPERATION_UPDATE, 'package' => '', 'repository' => '', 'reboot' => true, 'bootEnvironment' => null]);
	}

	/**
	 * Restart the appliance, by the command the console uses.
	 * @throws DomainException|RuntimeException
	 */
	public function reboot(): void {
		if ($this->job->status()['state'] === 'running') {
			throw new DomainException('A package operation is still running. Wait until it finishes before restarting.');
		}
		$result = ($this->command)([self::SHUTDOWN, '-r', 'now'], 4096, null);
		if ($result->exitCode !== 0) {
			throw new RuntimeException('The restart request failed.');
		}
	}

	/** pkg versions order by epoch (`,N`), then version, then port revision (`_N`). */
	public static function compare(string $a, string $b): int {
		$parts = static function (string $version): array {
			[$rest, $epoch] = array_pad(explode(',', $version, 2), 2, '0');
			[$base, $revision] = array_pad(explode('_', $rest, 2), 2, '0');
			return [(int)$epoch, $base, (int)$revision];
		};
		[$ea, $va, $ra] = $parts($a);
		[$eb, $vb, $rb] = $parts($b);
		return $ea <=> $eb ?: version_compare($va, $vb) ?: $ra <=> $rb;
	}

	public static function versionValid(string $version): bool {
		return preg_match('/\A[0-9][0-9A-Za-z.+_,~-]{0,63}\z/D', $version) === 1;
	}
}
