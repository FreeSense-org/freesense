<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

use Closure;
use DomainException;
use FreeSense\System\BootEnvironments\AutomaticEnvironments;
use FreeSense\System\BootEnvironments\BootEnvironmentService;
use FreeSense\System\BootEnvironments\BootEnvironmentSettings;
use FreeSense\System\CommandOutput;
use FreeSense\System\Packages\PackageCatalog;
use FreeSense\System\Packages\PackageJob;
use FreeSense\System\Packages\PackagePlan;
use FreeSense\System\Packages\SystemRepositories;
use RuntimeException;

/**
 * System > Update > System Update: check the signed FreeSense repositories, show what an update would change and run it as the one
 * background package job (`PackageJob`, shared with the Package Manager so the two never run together). Only the FreeSense system
 * repositories are used (pkg verifies their signature from the configuration the system writes for them); custom repositories are
 * invisible to it. On ZFS with automatic boot environments on (System > Boot Environments > Settings, the default) the update is
 * installed into a fresh clone (`AutomaticEnvironments`, `freesense-be update`) that is used for the next boot only and must pass the
 * first-boot health check, as 1.2 did; the running system is not changed. On UFS, or with automatic boot environments off, the
 * running system is updated in place after the caller confirms that it cannot be rolled back. An update never downgrades.
 * Reading never touches the network: the catalogues on disk are read; fetching them is the separate "check" job.
 */
final readonly class SystemUpdate {
	public const string PACKAGE = 'FreeSense-system';
	public const string STATE_DIRECTORY = '/var/run/freesense/update';
	public const string DATABASE_DIRECTORY = '/var/db/pkg';
	public const string SHUTDOWN = '/sbin/shutdown';
	public const string BE_TOOL = '/usr/local/sbin/freesense-be';
	public const string OPERATION_CHECK = 'system-check';
	public const string OPERATION_UPDATE = 'system-update';
	/** Annotation tags a repository may attach to FreeSense-system to carry its "what is new" text. */
	public const array NOTE_TAGS = ['release-notes', 'changelog'];
	private const string REBOOT_PATTERN = '/\AFreeBSD-(?:kernel|set-|base)/';
	private const int MAX_NOTE_BYTES = 8192;

	/** @param Closure(list<string>,int,?array<string,string>):CommandOutput $command */
	public function __construct(private Closure $command, private PackageCatalog $catalog, private PackageJob $job, private SystemRepositories $repositories,
		private BootEnvironmentService $bootEnvironments, private UpdateChannelCatalog $channels, private string $stateDirectory = self::STATE_DIRECTORY,
		private string $databaseDirectory = self::DATABASE_DIRECTORY, private ?Closure $clock = null, private ?AutomaticEnvironments $automatic = null) {}

	public static function standard(): self {
		return new self(CommandOutput::read(...), PackageCatalog::standard(), PackageJob::standard(), new SystemRepositories(), BootEnvironmentService::standard(),
			UpdateChannelCatalog::standard(), automatic: AutomaticEnvironments::standard());
	}

	/**
	 * Why there is nothing to update from. No System repository address is published for Development builds yet (the build
	 * publishes installer images and an Optional snapshot only), so that channel says so instead of calling it a
	 * configuration fault.
	 */
	private static function noRepository(?UpdateChannel $channel): string {
		return $channel === UpdateChannel::Development
			? 'The FreeSense System repository for Development builds is not published yet. Install a newer image to update.'
			: 'No FreeSense system repository is configured.';
	}

	public function job(): PackageJob {
		return $this->job;
	}

	/**
	 * The read model of the page.
	 * @return array<string,mixed>
	 */
	public function state(UpdateSettings $settings): array {
		$status = $this->job->status();
		$required = $this->resolve($status);
		$repositories = $this->repositories->updateSources();
		$installed = $this->installedVersion();
		$available = $repositories === [] ? null : $this->availableVersion($repositories);
		$data = ['channel' => $settings->channel->value, 'channelLabel' => $settings->channel->label(), 'channelOffered' => $this->channels->offers($settings->channel),
			'checkDisabled' => $settings->checkDisabled, 'repositories' => $repositories, 'installedVersion' => $installed ?? $this->channels->version(),
			'availableVersion' => $available, 'checkedAt' => $this->checkedAt(), 'zfs' => $this->bootEnvironments->environments() !== null,
			'rebootRequired' => $required, 'status' => $status, 'plan' => null, 'notes' => [], 'downgrade' => false, 'rebootAfter' => false, 'reasons' => [], 'upToDate' => false];
		if ($repositories === []) {
			$data['reasons'][] = self::noRepository($settings->channel);
			return $data;
		}
		if (!$data['channelOffered']) {
			$data['reasons'][] = UpdateSettings::ERROR_CHANNEL;
		}
		try {
			$plan = $this->plan();
		} catch (RuntimeException $error) {
			$data['reasons'][] = $error->getMessage();
			return $data;
		}
		$data['plan'] = $plan['plan']->toArray();
		$data['downgrade'] = $plan['downgrade'] || ($installed !== null && $available !== null && self::compare($available, $installed) < 0);
		$data['rebootAfter'] = $plan['reboot'];
		$changes = $plan['plan']->new !== [] || $plan['plan']->changed !== [] || $plan['plan']->removed !== [];
		$data['upToDate'] = !$changes && !$data['downgrade'];
		if ($changes) {
			$data['notes'] = $this->notes($repositories);
		}
		if ($data['downgrade']) {
			$data['reasons'][] = 'The repository offers an older version than the installed one. FreeSense never downgrades.';
		}
		if (in_array(self::PACKAGE, $plan['plan']->removed, true)) {
			$data['reasons'][] = 'The update would remove the FreeSense system package.';
		}
		return $data;
	}

	/**
	 * The dashboard notice: null when the check is disabled, otherwise whether the catalogues on disk hold a newer system.
	 * @return array{available:bool,version:?string}|null
	 */
	public function dashboardNotice(UpdateSettings $settings): ?array {
		if ($settings->checkDisabled) {
			return null;
		}
		$versions = $this->catalogVersions();
		return ['available' => $versions['installed'] !== null && $versions['offered'] !== null
			&& self::compare($versions['offered'], $versions['installed']) > 0, 'version' => $versions['offered']];
	}

	/** Read installed and signed repository catalogue versions without refreshing a repository. */
	public function catalogVersions(): array {
		$repositories = $this->repositories->updateSources();
		return ['installed'=>$this->installedVersion(), 'offered'=>$repositories === [] ? null : $this->availableVersion($repositories)];
	}

	/** Read-only snapshot of the installed catalogue's transaction and local recovery settings. */
	public function planSummary(UpdateSettings $settings, BootEnvironmentSettings $recovery): ?array {
		if ($settings->checkDisabled || $this->repositories->updateSources() === []) return null;
		$transaction = $this->plan();
		$plan = $transaction['plan'];
		$clone = $recovery->enabled && $this->bootEnvironments->environments() !== null;
		return [
			'install'=>count($plan->new), 'change'=>count($plan->changed), 'remove'=>count($plan->removed),
			'downgrade'=>$transaction['downgrade'], 'removesSystem'=>in_array(self::PACKAGE,$plan->removed,true),
			'channelOffered'=>$this->channels->offers($settings->channel), 'bootEnvironment'=>$clone,
			'automaticRollback'=>$clone && $recovery->automaticRollback,
			'reboot'=>($clone && ($plan->new !== [] || $plan->changed !== [] || $plan->removed !== [])) || $transaction['reboot']
		];
	}

	/**
	 * Fetch the catalogues of the system repositories (the check). Runs as the background job.
	 * @return string the job id
	 * @throws DomainException|RuntimeException
	 */
	public function check(?UpdateSettings $settings = null): string {
		if ($this->repositories->updateSources() === []) {
			throw new DomainException(self::noRepository($settings?->channel));
		}
		return $this->job->start($this->catalog->argv(['update', '-f'], false), ['operation' => self::OPERATION_CHECK, 'package' => '', 'repository' => '']);
	}

	/**
	 * Create the boot environment (ZFS) or take the UFS confirmation, then start the update job.
	 * @return array{job:string,bootEnvironment:?string}
	 * @throws UfsConfirmationRequired|DomainException|RuntimeException
	 */
	public function start(UpdateSettings $settings, bool $confirmUfs, BootEnvironmentSettings $environments = new BootEnvironmentSettings()): array {
		if (!$this->channels->offers($settings->channel)) {
			throw new DomainException(UpdateSettings::ERROR_CHANNEL);
		}
		if ($this->job->status()['state'] === 'running') {
			throw new DomainException('Another package operation is still running.');
		}
		$repositories = $this->repositories->updateSources();
		if ($repositories === []) {
			throw new DomainException(self::noRepository($settings->channel));
		}
		$plan = $this->plan();
		$installed = $this->installedVersion();
		$available = $this->availableVersion($repositories);
		if ($plan['downgrade'] || ($installed !== null && $available !== null && self::compare($available, $installed) < 0)) {
			throw new DomainException('The update would downgrade installed packages. FreeSense never downgrades.');
		}
		if ($plan['plan']->new === [] && $plan['plan']->changed === []) {
			throw new DomainException('The system is up to date. Check for updates first.');
		}
		if (in_array(self::PACKAGE, $plan['plan']->removed, true)) {
			throw new DomainException('The update would remove the FreeSense system package.');
		}
		$existing = $this->bootEnvironments->environments();
		if ($existing === null || !$environments->enabled) {
			if (!$confirmUfs) {
				throw new UfsConfirmationRequired($existing === null
					? 'This system has no boot environments (UFS). A failed update cannot be rolled back. Confirm to continue.'
					: 'Automatic boot environments are turned off. A failed update cannot be rolled back. Confirm to continue.');
			}
			$id = $this->job->start($this->catalog->argv(['upgrade', '-y', '-U'], false),
				['operation' => self::OPERATION_UPDATE, 'package' => '', 'repository' => '', 'reboot' => $plan['reboot'], 'bootEnvironment' => null]);
			$this->remember($id, $plan['reboot']);
			return ['job' => $id, 'bootEnvironment' => null];
		}
		$automatic = $this->automatic ?? new AutomaticEnvironments($this->bootEnvironments,
			new \FreeSense\System\BootEnvironments\BootEnvironmentProperties($this->command), fn(): int => $this->now());
		$prepared = $automatic->prepare($environments);
		$environment = $prepared['name'];
		try {
			$id = $this->job->start([self::BE_TOOL, 'update', $environment],
				['operation' => self::OPERATION_UPDATE, 'package' => '', 'repository' => '', 'reboot' => true, 'bootEnvironment' => $environment]);
		} catch (\Throwable $error) {
			try {
				$this->bootEnvironments->destroy($environment);
			} catch (\Throwable) {
				// The job did not start; a left-over clone is visible on the Boot Environments page.
			}
			throw $error;
		}
		$plan['reboot'] = true;
		$this->remember($id, $plan['reboot']);
		return ['job' => $id, 'bootEnvironment' => $environment];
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

	/** @return array{plan:PackagePlan,downgrade:bool,reboot:bool} */
	private function plan(): array {
		$result = $this->catalog->plan(['upgrade', '-n', '-U'], false);
		$plan = $result['plan'];
		if ($result['exitCode'] !== 0 && $plan->new === [] && $plan->changed === [] && $plan->removed === []) {
			throw new RuntimeException('pkg could not work out the update plan. Check for updates and try again.');
		}
		$downgrade = false;
		foreach ($plan->changed as $change) {
			if (preg_match('/\A(\S+)\s*->\s*(\S+)\z/', $change['detail'], $found) === 1 && self::compare($found[2], $found[1]) < 0) {
				$downgrade = true;
			}
		}
		$names = [...array_column($plan->new, 'name'), ...array_column($plan->changed, 'name')];
		return ['plan' => $plan, 'downgrade' => $downgrade,
			'reboot' => array_filter($names, static fn(string $name): bool => preg_match(self::REBOOT_PATTERN, $name) === 1) !== []];
	}

	private function installedVersion(): ?string {
		try {
			$output = ($this->command)($this->catalog->argv(['query', '%v', self::PACKAGE], false), 4096, PackageCatalog::ENVIRONMENT);
		} catch (RuntimeException) {
			return null;
		}
		$line = trim($output->stdout);
		return $output->exitCode === 0 && self::versionValid($line) ? $line : null;
	}

	/**
	 * The highest version any system repository offers.
	 * @param list<string> $repositories
	 */
	private function availableVersion(array $repositories): ?string {
		$best = null;
		foreach ($repositories as $repository) {
			try {
				$output = ($this->command)($this->catalog->argv(['rquery', '-U', '-r', $repository, '%v', self::PACKAGE], false), 4096, PackageCatalog::ENVIRONMENT);
			} catch (RuntimeException) {
				return null;
			}
			$line = trim($output->stdout);
			if ($output->exitCode === 0 && self::versionValid($line) && ($best === null || self::compare($line, $best) > 0)) {
				$best = $line;
			}
		}
		return $best;
	}

	/**
	 * What the repository says is new in the offered system package: its release-notes or changelog annotation, as plain lines.
	 * @param list<string> $repositories
	 * @return list<string>
	 */
	private function notes(array $repositories): array {
		foreach ($repositories as $repository) {
			try {
				$output = ($this->command)($this->catalog->argv(['rquery', '-U', '-r', $repository, "%At\x1f%Av", self::PACKAGE], false), 65536, PackageCatalog::ENVIRONMENT);
			} catch (RuntimeException) {
				continue;
			}
			if ($output->exitCode !== 0) {
				continue;
			}
			foreach (preg_split('/\r?\n/', $output->stdout) ?: [] as $line) {
				[$tag, $value] = array_pad(explode("\x1f", $line, 2), 2, '');
				if (!in_array($tag, self::NOTE_TAGS, true)) {
					continue;
				}
				$text = (string)preg_replace('/[^\x09\x20-\x7E\x{A0}-\x{10FFFF}]/u', '', substr($value, 0, self::MAX_NOTE_BYTES));
				$items = array_values(array_filter(array_map(static fn(string $item): string => trim($item, " \t-*"), preg_split('/\s*(?:\\\\n|;)\s*/', $text) ?: []),
					static fn(string $item): bool => $item !== ''));
				if ($items !== []) {
					return array_slice($items, 0, 100);
				}
			}
		}
		return [];
	}

	/** When the newest system catalogue on disk was fetched, or null. */
	private function checkedAt(): ?int {
		$newest = null;
		foreach ($this->repositories->updateSources() as $name) {
			$path = $this->databaseDirectory . '/repo-' . $name . '.sqlite';
			if (preg_match('/\A[A-Za-z0-9._-]+\z/', $name) === 1 && is_file($path)) {
				$time = filemtime($path);
				$newest = $time === false ? $newest : max($newest ?? 0, $time);
			}
		}
		return $newest;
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

	private function now(): int {
		return $this->clock === null ? time() : ($this->clock)();
	}

	/** Record that an update ran, so "reboot required" survives a later package job replacing the job record. */
	private function remember(string $id, bool $reboot): void {
		if (!$this->prepare()) {
			return;
		}
		@unlink($this->stateDirectory . '/reboot-required');
		file_put_contents($this->stateDirectory . '/pending.json', json_encode(['id' => $id, 'reboot' => $reboot], JSON_THROW_ON_ERROR));
	}

	/**
	 * Whether a restart is needed: an update that changed the kernel or base finished (or ended unclear) and the system has not restarted
	 * since. The marker lives under /var/run, which the system clears at boot.
	 * @param array<string,mixed> $status
	 */
	private function resolve(array $status): bool {
		$marker = $this->stateDirectory . '/reboot-required';
		$pending = $this->stateDirectory . '/pending.json';
		$raw = is_file($pending) ? file_get_contents($pending, length: 513) : false;
		$record = is_string($raw) && strlen($raw) <= 512 ? json_decode($raw, true) : null;
		if (is_array($record) && is_string($record['id'] ?? null)) {
			$same = ($status['job']['id'] ?? null) === $record['id'];
			if (!($same && $status['state'] === 'running')) {
				if (!($same && $status['state'] === 'failed') && ($record['reboot'] ?? false) === true && $this->prepare()) {
					file_put_contents($marker, $record['id']);
				}
				@unlink($pending);
			}
		}
		return is_file($marker);
	}

	private function prepare(): bool {
		return is_dir($this->stateDirectory) || @mkdir($this->stateDirectory, 0700, true) || is_dir($this->stateDirectory);
	}
}
