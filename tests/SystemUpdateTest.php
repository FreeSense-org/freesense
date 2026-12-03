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
use FreeSense\System\Packages\PackageJob;
use FreeSense\System\Update\ReleaseUpdate;
use FreeSense\System\Update\SystemUpdate;
use FreeSense\System\Update\UfsConfirmationRequired;
use FreeSense\System\Update\UpdateChannel;
use FreeSense\System\Update\UpdateChannelCatalog;
use FreeSense\System\Update\UpdateInterval;
use FreeSense\System\Update\UpdatePolicy;
use FreeSense\System\Update\UpdateSettings;
use FreeSense\System\Update\UpdateState;

/*
 * System Update on the release model: the read model of the last check (state file), the two background jobs (check, install), their
 * preconditions (a checked release, ZFS, boot environments on, no update waiting for a restart), the recovery job, the restart and the
 * page, command and grant registration. The release updater itself is ReleaseUpdateTest.
 */
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function sysCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

function sysRemove(string $path): void {
	exec('rm -rf ' . escapeshellarg($path));
}

/** A fake bectl, zfs, daemon and shutdown. Records every argument vector. */
final class FakeSystem {
	/** @var list<list<string>> */
	public array $ran = [];
	public bool $zfs = true;
	public bool $hold = false;
	public int $shutdownExit = 0;
	public string $jobLog = "Checking channel devel\nFS-JOB-EXIT 0\n";
	/** @var list<resource> */
	public array $handles = [];

	public function __invoke(array $argv, int $max, ?array $environment = null): CommandOutput {
		$this->ran[] = $argv;
		if ($argv[0] === '/sbin/shutdown') {
			sysCheck($argv === ['/sbin/shutdown', '-r', 'now'], 'The restart is the console command.');
			return new CommandOutput($this->shutdownExit, '');
		}
		if ($argv[0] === '/sbin/bectl') {
			sysCheck($argv[1] === 'list', 'Reading never changes a boot environment.');
			return $this->zfs ? new CommandOutput(0, "default\tNR\t/\t1.25G\t2026-10-01 08:00\n") : new CommandOutput(1, '');
		}
		if ($argv[0] === '/usr/local/libexec/freesense-daemon-exec') {
			sysCheck($argv[1] === '/usr/sbin/daemon' && in_array($argv[10], [SystemUpdate::TOOL, '/usr/local/sbin/pkg-static'], true), 'The job runs the updater or pkg through the shared job runner.');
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
		throw new RuntimeException('Unexpected command: ' . implode(' ', $argv));
	}

	public function release(): void {
		foreach ($this->handles as $handle) {
			flock($handle, LOCK_UN);
			fclose($handle);
		}
		$this->handles = [];
	}

	/** @return list<list<string>> the vectors that started a job or restarted */
	public function changes(): array {
		return array_values(array_filter($this->ran, static fn(array $argv): bool => $argv[0] === '/usr/local/libexec/freesense-daemon-exec' || $argv[0] === '/sbin/shutdown'));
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
mkdir($root, 0700);
try {
	$fake = new FakeSystem();
	$state = new UpdateState($root . '/state.json');
	$make = static function (FakeSystem $fake, string $suffix = '', ?UpdateChannelCatalog $channels = null) use ($root, $state): SystemUpdate {
		return new SystemUpdate($fake(...), new PackageJob($fake(...), $root . '/job' . $suffix), $state, new BootEnvironmentService($fake(...)),
			$channels ?? new UpdateChannelCatalog(UpdateChannel::cases(), null));
	};
	$settings = new UpdateSettings(UpdatePolicy::defaults()->withChannel(UpdateChannel::Development));
	$check = static function (array $change = []) use ($state): void {
		$state->recordCheck(array_replace_recursive(['at' => 1790000000, 'channel' => 'devel', 'current' => '2.0.0-dev.20261110.9',
			'offered' => ['id' => '2.0.0-dev.20261117.1', 'sequence' => 5, 'created' => 1789000000, 'reboot_required' => true, 'security' => false,
				'changes' => ['Kernel update', 'WebUI fixes'], 'layers' => ['base' => str_repeat('a', 64), 'system' => str_repeat('b', 64), 'optional' => str_repeat('c', 64)]],
			'refusals' => [], 'error' => null, 'error_code' => null, 'up_to_date' => false, 'updater_too_old' => false, 'rollback' => false], $change));
	};

	// 1. Version order (kept for the fleet inventory) and plain version text.
	sysCheck(SystemUpdate::compare('2.0.1', '2.0.0') > 0 && SystemUpdate::compare('2.0.0_2', '2.0.0_1') > 0 && SystemUpdate::compare('2.0.0,1', '2.9.0') > 0
		&& SystemUpdate::compare('2.0.10', '2.0.9') > 0 && SystemUpdate::compare('2.0.0', '2.0.0') === 0 && SystemUpdate::compare('1.2.9', '2.0.0') < 0,
		'pkg versions order by epoch, version, revision.');
	sysCheck(SystemUpdate::versionValid('2.0.0-dev.20261117.1') && !SystemUpdate::versionValid('') && !SystemUpdate::versionValid('v1') && !SystemUpdate::versionValid("1.0\n2"),
		'A version is plain text.');

	// 2. The read model before any check, and after one.
	$update = $make($fake);
	$before = $update->state($settings);
	sysCheck($before['availableVersion'] === null && $before['release'] === null && $before['checkedAt'] === null && $before['zfs'] === true && $before['installable'] === false
		&& $before['channel'] === 'devel' && $before['reasons'] === [] && $before['status']['state'] === 'idle' && $before['rebootRequired'] === false, 'Before a check nothing is offered.');
	$check();
	$after = $update->state($settings);
	sysCheck($after['availableVersion'] === '2.0.0-dev.20261117.1' && $after['checkedAt'] === 1790000000 && $after['installable'] === true && $after['rebootAfter'] === true
		&& $after['notes'] === ['Kernel update', 'WebUI fixes'] && $after['release']['layers'][1] === ['name' => 'system', 'digest' => str_repeat('b', 64)]
		&& $after['security'] === false && $after['rollback'] === false && $after['upToDate'] === false, 'The state shows the offered release from the state file.');
	$check(['refusals' => ['This release needs a newer updater. Update the updater first.'], 'updater_too_old' => true]);
	$refused = $update->state($settings);
	sysCheck($refused['installable'] === false && $refused['updaterTooOld'] === true && $refused['reasons'] === ['This release needs a newer updater. Update the updater first.'],
		'A refusal reason is shown and blocks the install.');
	$check(['error' => 'The update server could not be reached.', 'offered' => null]);
	sysCheck($update->state($settings)['reasons'] === ['The update server could not be reached.'], 'A failed check shows its sentence.');
	$check(['up_to_date' => true]);
	sysCheck($update->state($settings)['upToDate'] === true && $update->state($settings)['notes'] === [], 'An up-to-date system carries no notes.');
	$state->update(function (array $s): array {
		$s['last_check'] = null;
		return $s;
	});
	$check();
	$state->recordTrial(['boot_environment' => 'update-x', 'release' => '2.0.0-dev.20261117.1', 'created' => 1, 'layers' => [], 'at' => 2]);
	$waiting = $update->state($settings);
	sysCheck($waiting['rebootRequired'] === true && $waiting['trial']['bootEnvironment'] === 'update-x' && $waiting['installable'] === false, 'An update waiting for its first boot asks for a restart.');
	$state->update(function (array $s): array {
		$s['trial'] = null;
		$s['last_failure'] = ['at' => 5, 'release' => '2.0.0-dev.20261117.1', 'reason' => 'The packet filter is not enabled with a rule set.'];
		return $s;
	});
	sysCheck($update->state($settings)['failure']['reason'] === 'The packet filter is not enabled with a rule set.', 'A failed first boot is shown with its reason.');
	$state->update(function (array $s): array {
		$s['last_failure'] = null;
		return $s;
	});
	sysCheck($fake->changes() === [], 'Reading changes nothing and never fetches.');
	$summary = $update->planSummary($settings, new BootEnvironmentSettings());
	sysCheck($summary['change'] === 3 && $summary['bootEnvironment'] && $summary['automaticRollback'] && $summary['reboot'] && !$summary['downgrade'] && !$summary['removesSystem'],
		'The fleet summary counts the layers that change.');
	sysCheck($update->planSummary(new UpdateSettings(UpdatePolicy::defaults()->withInterval(UpdateInterval::Off)), new BootEnvironmentSettings()) === null, 'With the check off the fleet summary is empty.');

	// 3. The check job.
	$checker = $make($fake, '-check');
	$checker->check($settings);
	$job = $fake->changes()[0];
	sysCheck(array_slice($job, 10) === [SystemUpdate::TOOL, 'check', 'devel'], 'The check is the updater with the policy channel, as a job.');
	sysCheck($checker->state($settings)['status']['job']['operation'] === 'system-check', 'The check is recorded as its own operation.');

	// 4. The install job and its preconditions.
	$fake->ran = [];
	$installer = $make($fake, '-a');
	$started = $installer->start($settings, new BootEnvironmentSettings());
	sysCheck(is_string($started['job']) && $started['bootEnvironment'] === null && array_slice($fake->changes()[0], 10) === [SystemUpdate::TOOL, 'apply', 'devel']
		&& $installer->state($settings)['status']['job']['operation'] === 'system-update', 'Install runs the updater apply as the one job.');
	$fake->ran = [];
	$state->recordTrial(['boot_environment' => 'update-x', 'release' => 'r', 'created' => 1, 'layers' => [], 'at' => 2]);
	$refuses(fn() => $make($fake, '-b')->start($settings, new BootEnvironmentSettings()), DomainException::class, 'waits for a restart');
	$state->update(function (array $s): array {
		$s['trial'] = null;
		return $s;
	});
	$refuses(fn() => $make($fake, '-c')->start($settings, new BootEnvironmentSettings(false)), DomainException::class, 'turned off');
	$fake->zfs = false;
	$refuses(fn() => $make($fake, '-d')->start($settings, new BootEnvironmentSettings()), DomainException::class, 'needs ZFS; use the console recovery or reinstall');
	sysCheck($make($fake, '-d')->state($settings)['zfs'] === false && $make($fake, '-d')->state($settings)['installable'] === false, 'On UFS the page notifies and cannot install.');
	$fake->zfs = true;
	$check(['up_to_date' => true]);
	$refuses(fn() => $make($fake, '-e')->start($settings, new BootEnvironmentSettings()), DomainException::class, 'Check for updates first');
	$check(['refusals' => ['This release does not fit the base system it ships with (base ABI).']]);
	$refuses(fn() => $make($fake, '-e')->start($settings, new BootEnvironmentSettings()), DomainException::class, 'base ABI');
	$check(['refusals' => [], 'up_to_date' => false]);
	$narrow = new UpdateChannelCatalog([UpdateChannel::Stable], null);
	$refuses(fn() => $make($fake, '-f', $narrow)->start($settings, new BootEnvironmentSettings()), DomainException::class, 'downgrade the running system');
	sysCheck($fake->changes() === [], 'A refused install starts no job.');
	$fake->hold = true;
	$busy = $make($fake, '-g');
	$busy->start($settings, new BootEnvironmentSettings());
	$refuses(fn() => $busy->start($settings, new BootEnvironmentSettings()), DomainException::class, 'still running');
	$refuses(fn() => $busy->check($settings), DomainException::class, 'still running');
	$refuses(fn() => $busy->reboot(), DomainException::class, 'still running');
	$fake->release();
	$fake->hold = false;

	// 5. The recovery job.
	$fake->ran = [];
	file_put_contents($root . '/manifest.json', '{}');
	file_put_contents($root . '/manifest.json.sig', 'x');
	$recovery = $make($fake, '-h');
	$refuses(fn() => $recovery->recover('relative.json', false), DomainException::class, 'absolute path');
	$refuses(fn() => $recovery->recover($root . '/none.json', false), DomainException::class, '.sig');
	$recovery->recover($root . '/manifest.json', false);
	sysCheck(array_slice($fake->changes()[0], 10) === [SystemUpdate::TOOL, 'recover', $root . '/manifest.json'], 'Recovery runs the updater with the manifest path.');
	$fake->zfs = false;
	$ufs = $make($fake, '-i');
	$refuses(fn() => $ufs->recover($root . '/manifest.json', false), UfsConfirmationRequired::class, 'cannot be rolled back');
	$fake->ran = [];
	$ufs->recover($root . '/manifest.json', true);
	sysCheck(array_slice($fake->changes()[0], 10) === [SystemUpdate::TOOL, 'recover', $root . '/manifest.json', '--no-rollback'], 'A confirmed UFS recovery passes --no-rollback.');
	$fake->zfs = true;

	// 6. The restart and the dashboard notice.
	$fake->ran = [];
	$restarter = $make($fake, '-j');
	$restarter->reboot();
	sysCheck($fake->ran === [['/sbin/shutdown', '-r', 'now']], 'The restart is the command the console uses.');
	$fake->shutdownExit = 1;
	$refuses(fn() => $restarter->reboot(), RuntimeException::class, 'restart request failed');
	$notice = $make($fake, '-k', new UpdateChannelCatalog(UpdateChannel::cases(), null));
	sysCheck($notice->dashboardNotice($settings) === ['available' => true, 'version' => '2.0.0-dev.20261117.1']
		&& $notice->dashboardNotice(new UpdateSettings(UpdatePolicy::defaults()->withInterval(UpdateInterval::Off))) === null, 'The dashboard notice follows the update policy.');
	$check(['up_to_date' => true]);
	sysCheck($notice->dashboardNotice($settings)['available'] === false, 'The release the system runs is not an update.');
	$check(['up_to_date' => false]);

	// 7. Command and reader registration.
	$grant = 'page-system-update';
	sysCheck(SystemUpdateForm::Start->permission() === ApiPermission::EditSystemUpdate && SystemUpdateForm::Check->path() === '/api/v1/system/update/check'
		&& SystemUpdateForm::Start->path() === '/api/v1/system/update/start' && SystemUpdateForm::Reboot->path() === '/api/v1/system/update/reboot'
		&& isset(SystemUpdateForm::Reboot->schema()['confirmation']) && SystemUpdateForm::Start->schema()['fields'] === [], 'The commands sit under the page path.');
	sysCheck(ApiPermission::SystemUpdate->permits([$grant], []) && ApiPermission::EditSystemUpdate->permits([$grant], [])
		&& !ApiPermission::EditSystemUpdate->permits([$grant], [], true) && !ApiPermission::SystemUpdate->permits(['page-system-update-settings'], [])
		&& !ApiPermission::EditSystemUpdate->permits([$grant, 'user-config-readonly'], []), 'The grant governs the page.');
	foreach (SystemUpdateForm::cases() as $form) {
		sysCheck(ManagementRouter::systemCommands()[$form->value] === $form, 'The command is registered with the router.');
	}
	$configDir = $root . '/config';
	mkdir($configDir, 0700);
	$store = new ConfigurationStore($configDir);
	$store->initialize();
	$store->save('<freesense format="2.0"><system><hostname>fw</hostname><update><policy><channel>devel</channel></policy></update></system></freesense>');
	$page = new SystemUpdatePage($make($fake, '-l'));
	$packet = $page->read($store, $store->document(), SystemUpdateForm::PATH)->packet();
	sysCheck($packet['status'] === 200 && $packet['body']['data']['availableVersion'] === '2.0.0-dev.20261117.1' && $packet['body']['data']['log']['offset'] === 0
		&& $packet['body']['data']['channel'] === 'devel' && $packet['body']['data']['automaticBootEnvironments'] === true, 'The reader serves the state and the log.');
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
	$reject(fn() => $run(SystemUpdateForm::Start, [], static fn() => throw new FormError(403, 'forbidden', 'No.'), $make($fake, '-m')), 403, 'forbidden');
	$ok = $run(SystemUpdateForm::Start, [], null, $make($fake, '-m'));
	sysCheck($ok['message'] === 'The update started.' && is_string($ok['job']), 'The command starts the job.');
	$fake->zfs = false;
	$reject(fn() => $run(SystemUpdateForm::Start, [], null, $make($fake, '-n')), 409, 'update_refused');
	$fake->zfs = true;
	$fake->hold = true;
	$held = $make($fake, '-o');
	$held->job()->start(['/usr/local/sbin/pkg-static', 'install', '-y', 'x'], ['operation' => 'install', 'package' => 'x', 'repository' => 'FreeSense']);
	$reject(fn() => $run(SystemUpdateForm::Check, [], null, $held), 409, 'update_refused');
	$fake->release();
	$fake->hold = false;
	$checked = $run(SystemUpdateForm::Check, [], null, $make($fake, '-p'));
	sysCheck($checked['message'] === 'Checking for updates.' && is_string($checked['job']), 'The check command starts the job.');
	$fake->shutdownExit = 0;
	$restarted = $run(SystemUpdateForm::Reboot, [], null, $make($fake, '-q'));
	sysCheck($restarted === ['message' => 'The appliance is restarting.'], 'The restart command answers before the appliance goes down.');
	$fake->shutdownExit = 1;
	$reject(fn() => $run(SystemUpdateForm::Reboot, [], null, $make($fake, '-q')), 503, 'update_failed');
	sysCheck(ReleaseUpdate::UFS_REFUSAL === 'Automatic update needs ZFS; use the console recovery or reinstall.', 'The UFS refusal is one sentence in one place.');
} finally {
	sysRemove($root);
}
echo "ok\n";
