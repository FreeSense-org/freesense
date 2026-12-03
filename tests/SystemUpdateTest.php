<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementRouter;
use FreeSense\Http\Update\SystemUpdateForm;
use FreeSense\Http\Update\SystemUpdatePage;
use FreeSense\System\BootEnvironments\BootEnvironmentService;
use FreeSense\System\BootEnvironments\BootEnvironmentSettings;
use FreeSense\System\CommandOutput;
use FreeSense\System\Packages\PackageCatalog;
use FreeSense\System\Packages\PackageJob;
use FreeSense\System\Packages\PackageRepositoryFiles;
use FreeSense\System\Packages\SystemRepositories;
use FreeSense\System\Update\SystemUpdate;
use FreeSense\System\Update\UfsConfirmationRequired;
use FreeSense\System\Update\UpdateChannel;
use FreeSense\System\Update\UpdateChannelCatalog;
use FreeSense\System\Update\UpdateSettings;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function sysCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

function sysRemove(string $path): void {
	foreach (glob($path . '/{,.}*', GLOB_BRACE) ?: [] as $file) {
		if (is_dir($file) && !in_array(basename($file), ['.', '..'], true)) {
			sysRemove($file);
		} elseif (is_file($file)) {
			unlink($file);
		}
	}
	is_dir($path) && rmdir($path);
}

/** A fake pkg-static, daemon, bectl and shutdown. Records every argument vector. */
final class FakeSystem {
	/** @var list<list<string>> */
	public array $ran = [];
	public string $installed = '2.0.0';
	public string $offered = '2.0.1';
	public string $plan = "Updating FreeSense repository catalogue...\nChecking for upgrades (2 candidates): 100%\nThe following 2 package(s) will be affected (of 0 checked):\n\n"
		. "Installed packages to be UPGRADED:\n\tFreeBSD-kernel-freesense: 2.0.0 -> 2.0.1 [FreeSense]\n\tFreeSense-system: 2.0.0 -> 2.0.1 [FreeSense]\n\nNumber of packages to be upgraded: 2\n";
	public int $planExit = 0;
	public string $notes = "release-notes\x1fFaster boot;Fixes the update page\\nSecurity fixes\nrepo-note\x1fignored\n";
	public bool $zfs = true;
	public bool $hold = false;
	public int $daemonExit = 0;
	public string $jobLog = "Upgrading FreeSense-system...\nFS-JOB-EXIT 0\n";
	public int $shutdownExit = 0;
	/** @var list<resource> */
	public array $handles = [];
	/** @var list<string> */
	public array $bootEnvironments = ['default'];
	/** @var array<string,array<string,string>> freesense:* properties by boot environment */
	public array $props = [];

	public function __invoke(array $argv, int $max, ?array $environment = null): CommandOutput {
		$this->ran[] = $argv;
		if ($argv[0] === '/sbin/shutdown') {
			sysCheck($argv === ['/sbin/shutdown', '-r', 'now'], 'The restart is the console command.');
			return new CommandOutput($this->shutdownExit, '');
		}
		if ($argv[0] === '/sbin/zfs') {
			if (!$this->zfs) {
				return new CommandOutput(1, '');
			}
			if ($argv[1] === 'list') {
				return new CommandOutput(0, "zroot/ROOT/default\n");
			}
			if ($argv[1] === 'get') {
				$out = '';
				foreach ($this->props as $name => $values) {
					foreach ($values as $key => $value) {
						$out .= "zroot/ROOT/$name\tfreesense:$key\t$value\n";
					}
				}
				return new CommandOutput(0, $out);
			}
			$name = substr(end($argv), strlen('zroot/ROOT/'));
			if ($argv[1] === 'set') {
				[$key, $value] = explode('=', substr($argv[2], strlen('freesense:')), 2);
				$this->props[$name][$key] = $value;
			} else {
				unset($this->props[$name][substr($argv[2], strlen('freesense:'))]);
			}
			return new CommandOutput(0, '');
		}
		if ($argv[0] === '/sbin/bectl') {
			if (!$this->zfs) {
				return new CommandOutput(1, '');
			}
			if ($argv[1] === 'list') {
				$out = '';
				foreach ($this->bootEnvironments as $name) {
					$out .= "$name\t" . ($name === 'default' ? 'NR' : '-') . "\t" . ($name === 'default' ? '/' : '-') . "\t1.25G\t2026-10-01 08:00\n";
				}
				return new CommandOutput(0, $out);
			}
			if ($argv[1] === 'destroy') {
				$this->bootEnvironments = array_values(array_diff($this->bootEnvironments, [end($argv)]));
				return new CommandOutput(0, '');
			}
			sysCheck($argv[1] === 'create' && $argv[2] === '-r' && count($argv) === 4, 'Only a recursive create changes a boot environment here.');
			$this->bootEnvironments[] = $argv[3];
			return new CommandOutput(0, '');
		}
		if ($argv[0] === '/usr/local/libexec/freesense-daemon-exec') {
			sysCheck($argv[1] === '/usr/sbin/daemon' && in_array($argv[10], [PackageCatalog::PKG, SystemUpdate::BE_TOOL], true),
				'The job runs pkg or the boot environment update through the shared job runner.');
			if ($this->daemonExit !== 0) {
				return new CommandOutput($this->daemonExit, '');
			}
			file_put_contents($argv[5], $this->jobLog);
			$pid = fopen($argv[3], 'c');
			if ($this->hold) {
				flock($pid, LOCK_EX | LOCK_NB);
				$this->handles[] = $pid;
			} else {
				fclose($pid);
			}
			return new CommandOutput(0, '');
		}
		sysCheck($argv[0] === PackageCatalog::PKG && $argv[1] === '-o' && $argv[2] === 'REPOS_DIR=' . (new PackageRepositoryFiles())->reposDirectories(false),
			'pkg sees the system repositories only (no custom directory).');
		sysCheck($environment === PackageCatalog::ENVIRONMENT, 'pkg runs with the fixed environment.');
		$args = array_slice($argv, 3);
		switch ($args[0]) {
			case 'query':
				return new CommandOutput(0, $this->installed . "\n");
			case 'rquery':
				sysCheck($args[1] === '-U' && $args[2] === '-r' && $args[5] === SystemUpdate::PACKAGE, 'rquery reads the catalogue on disk, one repository, the system package.');
				return new CommandOutput(0, $args[4] === '%v' ? $this->offered . "\n" : $this->notes);
			case 'upgrade':
				sysCheck($args === ['upgrade', '-n', '-U'], 'The plan is a dry run on the catalogues on disk.');
				return new CommandOutput($this->planExit, $this->plan);
		}
		throw new RuntimeException('Unexpected command: ' . implode(' ', $argv));
	}

	public function release(): void {
		foreach ($this->handles as $handle) {
			flock($handle, LOCK_UN);
			fclose($handle);
		}
		$this->handles = [];
	}

	/** @return list<list<string>> pkg and bectl vectors that changed something */
	public function changes(): array {
		return array_values(array_filter($this->ran, static fn(array $argv): bool => ($argv[0] === '/sbin/bectl' && $argv[1] !== 'list')
			|| ($argv[0] === '/sbin/zfs' && in_array($argv[1], ['set', 'inherit'], true))
			|| $argv[0] === '/usr/local/libexec/freesense-daemon-exec' || $argv[0] === '/sbin/shutdown'));
	}
}

$refuses = static function (callable $run, string $class, string $contains = ''): Throwable {
	try {
		$run();
	} catch (Throwable $error) {
		sysCheck($error instanceof $class && ($contains === '' || str_contains($error->getMessage(), $contains)), 'Unexpected refusal ' . $error::class . ': ' . $error->getMessage());
		return $error;
	}
	throw new RuntimeException('Expected a refusal: ' . $class);
};

$root = sys_get_temp_dir() . '/fs20-sysupdate-' . bin2hex(random_bytes(8));
mkdir($root . '/repos', 0700, true);
mkdir($root . '/db', 0700);
file_put_contents($root . '/repos/FreeSense.conf',
	"FreeSense: {\n\turl: \"https://pkg.example.invalid/system\",\n\tsignature_type: \"fingerprints\",\n\tfingerprints: \"/usr/share/keys/freesense\",\n\tenabled: yes\n}\n");
file_put_contents($root . '/db/repo-FreeSense.sqlite', 'x');
touch($root . '/db/repo-FreeSense.sqlite', 1790000000);
try {
	$fake = new FakeSystem();
	$make = static function (FakeSystem $fake, string $suffix = '', ?UpdateChannelCatalog $channels = null) use ($root): SystemUpdate {
		return new SystemUpdate($fake(...), new PackageCatalog($fake(...), new PackageRepositoryFiles()), new PackageJob($fake(...), $root . '/job' . $suffix),
			new SystemRepositories($root . '/repos'), new BootEnvironmentService($fake(...)), $channels ?? new UpdateChannelCatalog(UpdateChannel::cases(), null),
			$root . '/state' . $suffix, $root . '/db', static fn(): int => 1790003600);
	};
	$settings = new UpdateSettings(UpdateChannel::Stable, false);

	// 1. Version order: epoch, version, port revision.
	sysCheck(SystemUpdate::compare('2.0.1', '2.0.0') > 0 && SystemUpdate::compare('2.0.0_2', '2.0.0_1') > 0 && SystemUpdate::compare('2.0.0,1', '2.9.0') > 0
		&& SystemUpdate::compare('2.0.10', '2.0.9') > 0 && SystemUpdate::compare('2.0.0', '2.0.0') === 0
			&& SystemUpdate::compare('1.2.9', '2.0.0') < 0, 'pkg versions order by epoch, version, revision.');
	sysCheck(SystemUpdate::versionValid('2.0.0_1,1') && !SystemUpdate::versionValid('') && !SystemUpdate::versionValid('v1')
		&& !SystemUpdate::versionValid("1.0\n2"), 'A version is plain text.');

	// 2. The read model: installed vs available, the plan, the notes, ZFS and the check date.
	$update = $make($fake);
	$state = $update->state($settings);
	sysCheck($state['installedVersion'] === '2.0.0' && $state['availableVersion'] === '2.0.1' && $state['zfs'] === true
		&& $state['upToDate'] === false && $state['downgrade'] === false
		&& $state['rebootAfter'] === true && $state['reasons'] === [] && $state['checkedAt'] === 1790000000 && $state['repositories'] === ['FreeSense']
		&& count($state['plan']['changed']) === 2 && $state['plan']['changed'][1]['name'] === 'FreeSense-system' && $state['rebootRequired'] === false
		&& $state['status']['state'] === 'idle' && $state['channel'] === 'stable', 'The state shows installed, available and the plan.');
	sysCheck($state['notes'] === ['Faster boot', 'Fixes the update page', 'Security fixes'], 'The repository notes become a list; other annotations are ignored.');
	$preview = $update->planSummary($settings, new BootEnvironmentSettings());
	sysCheck($preview['change'] === 2 && $preview['automaticRollback'] && $preview['bootEnvironment'] && $preview['reboot']
		&& !$preview['downgrade'] && !$preview['removesSystem'], 'Dry-run transaction and recovery settings disagree.');
	sysCheck($fake->changes() === [], 'Reading changes nothing and never fetches.');
	$fake->plan = "Checking for upgrades (0 candidates): 100%\nYour packages are up to date.\n";
	$fake->offered = '2.0.0';
	$current = $make($fake)->state($settings);
	sysCheck($current['upToDate'] === true && $current['notes'] === [] && $current['plan']['changed'] === [], 'An up-to-date system says so and carries no notes.');
	$fake->planExit = 1;
	$broken = $make($fake)->state($settings);
	sysCheck($broken['plan'] === null && $broken['reasons'] !== [], 'A plan pkg cannot work out is reported, not hidden.');
	$fake->planExit = 0;
	mkdir($root . '/optional-only', 0700);
	file_put_contents($root . '/optional-only/FreeSense-optional.conf', 'FreeSense-optional: { enabled: yes }');
	$noRepo = new SystemUpdate($fake(...), new PackageCatalog($fake(...), new PackageRepositoryFiles()),
		new PackageJob($fake(...), $root . '/job-none'), new SystemRepositories($root . '/optional-only'),
		new BootEnvironmentService($fake(...)), new UpdateChannelCatalog(UpdateChannel::cases(), null), $root . '/state-none', $root . '/db');
	sysCheck($noRepo->state($settings)['reasons'] === ['No FreeSense system repository is configured.'], 'Without a system repository there is nothing to check.');
	$refuses(fn() => $noRepo->check(), DomainException::class, 'No FreeSense system repository');
	$development = new UpdateSettings(UpdateChannel::Development, false);
	sysCheck($noRepo->state($development)['reasons'] === ['The FreeSense System repository for Development builds is not published yet. Install a newer image to update.'],
		'A Development build says the System repository is not published yet.');
	$refuses(fn() => $noRepo->check($development), DomainException::class, 'not published yet');
	sysCheck(UpdateChannel::fromStored(null, '2.0.0-dev.20261202.28') === UpdateChannel::Development
		&& UpdateChannel::fromStored('', '2.0.0-DEVELOPMENT') === UpdateChannel::Development
		&& UpdateChannel::fromStored('stable', '2.0.0-dev.20261202.28') === UpdateChannel::Stable
		&& UpdateChannel::fromStored(null, '2.0.0') === UpdateChannel::Stable && UpdateChannel::fromStored(null) === UpdateChannel::Stable,
		'A branch that was never saved follows the build: Development on a Development build.');

	// 3. Never downgrade.
	$fake->plan = "Installed packages to be DOWNGRADED:\n\tFreeSense-system: 2.0.1 -> 2.0.0 [FreeSense]\n\nNumber of packages to be downgraded: 1\n";
	$fake->installed = '2.0.1';
	$fake->offered = '2.0.0';
	$down = $make($fake)->state($settings);
	sysCheck($down['downgrade'] === true && $down['reasons'] !== [], 'A downgrade in the plan or the offered version is flagged.');
	$refuses(fn() => $make($fake)->start($settings, false), DomainException::class, 'downgrade');
	$fake->plan = "Installed packages to be UPGRADED:\n\tFreeSense-pkg-Avahi: 1.0 -> 1.1 [FreeSense]\n\nNumber of packages to be upgraded: 1\n";
	$refuses(fn() => $make($fake)->start($settings, false), DomainException::class, 'downgrade');
	sysCheck($fake->changes() === [], 'A refused update creates no boot environment and starts no job.');
	$fake->installed = '2.0.0';
	$fake->offered = '2.0.1';

	// 4. The channel guard of Update Settings: a channel the catalogue does not offer cannot update.
	$narrow = new UpdateChannelCatalog([UpdateChannel::Stable], null);
	$refuses(fn() => $make($fake, '', $narrow)->start(new UpdateSettings(UpdateChannel::Testing, false), false), DomainException::class, 'downgrade the running system');
	sysCheck(in_array(UpdateSettings::ERROR_CHANNEL, $make($fake, '', $narrow)->state(new UpdateSettings(UpdateChannel::Testing, false))['reasons'],
		true), 'The state names the channel refusal.');

	// 5. Up to date, nothing to start.
	$fake->plan = "Your packages are up to date.\n";
	$refuses(fn() => $make($fake)->start($settings, false), DomainException::class, 'up to date');

	// 6. The update on ZFS (1.2 model): a recursive clone marked automatic/preparing with its rollback, then the job installs into it.
	$fake->plan =
		"Installed packages to be UPGRADED:\n\tFreeBSD-kernel-freesense: 2.0.0 -> 2.0.1 [FreeSense]\n\tFreeSense-system: 2.0.0 -> 2.0.1 [FreeSense]\n\nNumber of packages to be upgraded: 2\n";
	$update = $make($fake, '-a');
	$started = $update->start($settings, false, new BootEnvironmentSettings(true, true, 3, 240));
	sysCheck($started['bootEnvironment'] === 'update-' . gmdate('Ymd-His', 1790003600), 'The boot environment is named by the clock.');
	$changes = $fake->changes();
	$be = $started['bootEnvironment'];
	sysCheck(count($changes) === 7 && $changes[0] === ['/sbin/bectl', 'create', '-r', $be]
		&& $fake->props[$be] === ['origin' => 'automatic', 'created' => gmdate('Y-m-d\\TH:i:s\\Z', 1790003600), 'health' => 'preparing',
			'rollback' => 'default', 'verifydeadline' => '240']
		&& $changes[6][0] === '/usr/local/libexec/freesense-daemon-exec' && array_slice($changes[6], 10) === [SystemUpdate::BE_TOOL, 'update', $be],
		'The clone is created and marked before the job upgrades it.');
	$after = $update->state($settings);
	sysCheck($after['status']['state'] === 'succeeded' && $after['status']['job']['operation'] === 'system-update'
		&& $after['status']['job']['bootEnvironment'] === $started['bootEnvironment']
		&& $after['rebootRequired'] === true && is_file($root . '/state-a/reboot-required'), 'A finished kernel update requires a restart.');
	sysCheck($update->job()->log(0)['text'] === "Upgrading FreeSense-system...\nexit status 0\n", 'The browser polls the shared job log.');
	sysCheck($make($fake, '-a')->state($settings)['rebootRequired'] === true, 'The restart-required state survives a new request.');
	unlink($root . '/state-a/reboot-required');
	sysCheck($make($fake, '-a')->state($settings)['rebootRequired'] === false, 'A restart (the marker is gone) clears the state.');

	// 7. One at a time: a running job refuses a second update, a check, a restart.
	$fake->hold = true;
	$fake->bootEnvironments = ['default'];
	$busy = $make($fake, '-b');
	$busy->start($settings, false);
	$envCount = count($fake->bootEnvironments);
	$refuses(fn() => $busy->start($settings, false), DomainException::class, 'still running');
	$refuses(fn() => $busy->check(), DomainException::class, 'still running');
	$refuses(fn() => $busy->reboot(), DomainException::class, 'still running');
	sysCheck(count($fake->bootEnvironments) === $envCount && $busy->state($settings)['status']['state'] === 'running', 'A refused second update leaves no extra boot environment.');
	$fake->release();
	// A package job from the Package Manager shares the lock: after an unrelated job replaced the record, the restart marker is still honoured.
	$fake->hold = false;
	$busy->job()->start([PackageCatalog::PKG, 'install', '-y', 'x'], ['operation' => 'install', 'package' => 'x', 'repository' => 'FreeSense']);
	sysCheck($busy->state($settings)['rebootRequired'] === true, 'A later package job does not lose the restart-required state.');

	// 8. A failed update does not ask for a restart.
	$fake->jobLog = "pkg: failure\nFS-JOB-EXIT 1\n";
	$failing = $make($fake, '-c');
	$failing->start($settings, false);
	$failed = $failing->state($settings);
	sysCheck($failed['status']['state'] === 'failed' && $failed['status']['exitCode'] === 1 && $failed['rebootRequired'] === false, 'A failed update needs no restart.');
	$fake->jobLog = "Upgrading FreeSense-system...\nFS-JOB-EXIT 0\n";

	// 8b. Automatic boot environments switched off: the running system is updated in place after the confirmation.
	$off = new BootEnvironmentSettings(false, true, 3, 300);
	$before = count($fake->changes());
	$refuses(fn() => $make($fake, '-c2')->start($settings, false, $off), UfsConfirmationRequired::class, 'turned off');
	$inPlace = $make($fake, '-c3')->start($settings, true, $off);
	$last = $fake->changes()[count($fake->changes()) - 1];
	sysCheck($inPlace['bootEnvironment'] === null && count($fake->changes()) === $before + 1
		&& array_slice($last, 10, 6) === [PackageCatalog::PKG, '-o', 'REPOS_DIR=' . (new PackageRepositoryFiles())->reposDirectories(false),
		'upgrade', '-y', '-U'],
		'With automatic boot environments off, pkg upgrades the running system and no clone is made.');

	// 8c. Retention: automatic, unused, settled environments beyond retention_auto - 1 are destroyed before the new clone.
	$fake->bootEnvironments = ['default', 'update-old1', 'update-old2', 'update-old3', 'manual-one', 'update-waiting'];
	$fake->props = ['update-old1' => ['origin' => 'automatic', 'created' => '2026-01-01T00:00:00Z', 'health' => 'healthy'],
		'update-old2' => ['origin' => 'automatic', 'created' => '2026-02-01T00:00:00Z', 'health' => 'failed'],
		'update-old3' => ['origin' => 'automatic', 'created' => '2026-03-01T00:00:00Z', 'health' => 'healthy'],
		'manual-one' => ['origin' => 'manual'], 'update-waiting' => ['origin' => 'automatic', 'created' => '2025-01-01T00:00:00Z', 'health' => 'pending']];
	$kept = $make($fake, '-c4')->start($settings, false, new BootEnvironmentSettings(true, true, 2, 300));
	sysCheck(!in_array('update-old1', $fake->bootEnvironments, true) && !in_array('update-old2', $fake->bootEnvironments, true)
		&& in_array('update-old3', $fake->bootEnvironments, true) && in_array('manual-one', $fake->bootEnvironments, true) && in_array('update-waiting', $fake->bootEnvironments, true)
		&& in_array($kept['bootEnvironment'], $fake->bootEnvironments, true), 'Retention keeps the newest automatic one plus the new clone; manual and pending ones stay.');
	$fake->bootEnvironments = ['default'];
	$fake->props = [];

	// 9. UFS: no boot environment, the update waits for the confirmation.
	$fake->zfs = false;
	$ufs = $make($fake, '-d');
	sysCheck($ufs->state($settings)['zfs'] === false, 'The state says there are no boot environments.');
	$refuses(fn() => $ufs->start($settings, false), UfsConfirmationRequired::class, 'UFS');
	$before = count($fake->changes());
	$refuses(fn() => $ufs->start($settings, false), UfsConfirmationRequired::class);
	sysCheck(count($fake->changes()) === $before, 'Without the confirmation no job starts.');
	$confirmed = $ufs->start($settings, true);
	sysCheck($confirmed['bootEnvironment'] === null && count($fake->changes()) === $before + 1, 'With the confirmation the update runs without a boot environment.');
	$fake->zfs = true;

	// 10. A boot environment that cannot be created stops the update.
	$bad = new FakeSystem();
	$bad->bootEnvironments = ['default'];
	$noCreate = new SystemUpdate($bad(...), new PackageCatalog($bad(...), new PackageRepositoryFiles()), new PackageJob($bad(...), $root . '/job-e'),
		new SystemRepositories($root . '/repos'),
		new BootEnvironmentService(static function (array $argv, int $max) use ($bad): CommandOutput {
			return $argv[1] === 'list' ? $bad($argv, $max) : new CommandOutput(1, '');
		}), new UpdateChannelCatalog(UpdateChannel::cases(), null), $root . '/state-e', $root . '/db', static fn(): int => 1790003600);
	$refuses(fn() => $noCreate->start($settings, false), RuntimeException::class);
	sysCheck(array_filter($bad->changes(), static fn(array $argv): bool => $argv[0] === '/usr/local/libexec/freesense-daemon-exec') === [],
		'No update starts when its boot environment cannot be created.');

	// 11. The check job and the restart.
	$fake->ran = [];
	$checker = $make($fake, '-f');
	$checker->check();
	$job = $fake->changes()[0];
	sysCheck(array_slice($job, 10) === [PackageCatalog::PKG, '-o', 'REPOS_DIR=' . (new PackageRepositoryFiles())->reposDirectories(false), 'update', '-f'],
		'The check fetches the system catalogues through the job.');
	sysCheck($checker->state($settings)['status']['job']['operation'] === 'system-check', 'The check is recorded as its own operation.');
	$fake->ran = [];
	$checker->reboot();
	sysCheck($fake->ran === [['/sbin/shutdown', '-r', 'now']], 'The restart is the command the console uses.');
	$fake->shutdownExit = 1;
	$refuses(fn() => $checker->reboot(), RuntimeException::class, 'restart request failed');

	// 12. The dashboard notice follows the Disable-check flag.
	$fake->offered = '2.0.1';
	$fake->installed = '2.0.0';
	$notice = $make($fake, '-g');
	sysCheck($notice->dashboardNotice($settings) === ['available' => true, 'version' => '2.0.1'] && $notice->dashboardNotice(new UpdateSettings(UpdateChannel::Stable, true)) === null,
		'The dashboard check is off when Disable-check is set, and reports a newer version otherwise.');
	$fake->offered = '2.0.0';
	sysCheck($notice->dashboardNotice($settings) === ['available' => false, 'version' => '2.0.0'], 'An equal version is not an update.');
	$fake->offered = '2.0.1';

	// 13. Command and reader registration.
	$grant = 'page-system-update';
	sysCheck(SystemUpdateForm::Start->permission() === ApiPermission::EditSystemUpdate && SystemUpdateForm::Check->path() === '/api/v1/system/update/check'
		&& SystemUpdateForm::Start->path() === '/api/v1/system/update/start' && SystemUpdateForm::Reboot->path() === '/api/v1/system/update/reboot'
		&& isset(SystemUpdateForm::Reboot->schema()['confirmation'])
			&& SystemUpdateForm::Start->schema()['fields']['confirmUfs']['type'] === 'boolean', 'The commands sit under the page path.');
	sysCheck(ApiPermission::SystemUpdate->permits([$grant], []) && ApiPermission::EditSystemUpdate->permits([$grant], [])
		&& !ApiPermission::EditSystemUpdate->permits([$grant], [], true)
		&& !ApiPermission::SystemUpdate->permits(['page-system-update-settings'], [])
			&& !ApiPermission::EditSystemUpdate->permits([$grant, 'user-config-readonly'], []), 'The grant governs the page.');
	foreach (SystemUpdateForm::cases() as $form) {
		sysCheck(ManagementRouter::systemCommands()[$form->value] === $form, 'The command is registered with the router.');
	}
	$configDir = $root . '/config';
	mkdir($configDir, 0700);
	$store = new ConfigurationStore($configDir);
	$store->initialize();
	$store->save('<freesense format="2.0"><system><hostname>fw</hostname><pkg_repo_conf_path>stable</pkg_repo_conf_path></system></freesense>');
	$page = new SystemUpdatePage($make($fake, '-h'));
	$packet = $page->read($store, $store->document(), SystemUpdateForm::PATH)->packet();
	sysCheck($packet['status'] === 200 && $packet['body']['data']['availableVersion'] === '2.0.1' && $packet['body']['data']['log']['offset'] === 0
		&& $packet['body']['data']['channel'] === 'stable', 'The reader serves the state and the log.');
	sysCheck($page->read($store, $store->document(), SystemUpdateForm::PATH . '/x')->packet()['status'] === 404, 'The reader serves the page path only.');

	$run = static function (SystemUpdateForm $form, array $body, ?Closure $authorize, SystemUpdate $service) use ($store): array {
		$values = FormInput::read(['CONTENT_TYPE' => 'application/json'], $form->schema(), json_encode((object)$body, JSON_THROW_ON_ERROR));
		return $form->execute($store, $values, $authorize ?? static fn() => null, $service);
	};
	$reject = static function (callable $call, int $status, string $code): void {
		try {
			$call();
		} catch (FormError $error) {
			sysCheck($error->status === $status && $error->reason === $code, "Unexpected refusal {$error->status} {$error->reason}: {$error->getMessage()}");
			return;
		}
		throw new RuntimeException('Expected a refusal.');
	};
	$fake->plan = "Installed packages to be UPGRADED:\n\tFreeSense-system: 2.0.0 -> 2.0.1 [FreeSense]\n\nNumber of packages to be upgraded: 1\n";
	$fake->zfs = false;
	$reject(fn() => $run(SystemUpdateForm::Start, ['confirmUfs' => false], null, $make($fake, '-i')), 409, 'ufs_confirmation_required');
	$reject(fn() => $run(SystemUpdateForm::Start, ['confirmUfs' => 'yes'], null, $make($fake, '-i')), 422, 'invalid_fields');
	$reject(fn() => $run(SystemUpdateForm::Start, ['confirmUfs' => true], static fn() => throw new FormError(403, 'forbidden', 'No.'), $make($fake, '-i')), 403, 'forbidden');
	$ok = $run(SystemUpdateForm::Start, ['confirmUfs' => true], null, $make($fake, '-i'));
	sysCheck($ok['message'] === 'The update started.' && is_string($ok['job']) && $ok['bootEnvironment'] === null, 'The command starts the job.');
	$fake->hold = true;
	$held = $make($fake, '-j');
	$held->job()->start([PackageCatalog::PKG, 'install', '-y', 'x'], ['operation' => 'install', 'package' => 'x', 'repository' => 'FreeSense']);
	$reject(fn() => $run(SystemUpdateForm::Check, [], null, $held), 409, 'update_refused');
	$fake->release();
	$fake->hold = false;
	$checked = $run(SystemUpdateForm::Check, [], null, $make($fake, '-j2'));
	sysCheck($checked['message'] === 'Checking for updates.' && is_string($checked['job']), 'The check command starts the job.');
	$fake->shutdownExit = 0;
	$restarted = $run(SystemUpdateForm::Reboot, [], null, $make($fake, '-k'));
	sysCheck($restarted === ['message' => 'The appliance is restarting.'], 'The restart command answers before the appliance goes down.');
	$fake->shutdownExit = 1;
	$reject(fn() => $run(SystemUpdateForm::Reboot, [], null, $make($fake, '-k')), 503, 'update_failed');
} finally {
	sysRemove($root);
}
echo "ok\n";
