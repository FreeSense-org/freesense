<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Update\BootEnvironmentPage;
use FreeSense\Http\Update\BootEnvironmentSettingsForm;
use FreeSense\Http\Update\BootEnvironmentSettingsPage;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementRouter;
use FreeSense\Notifications\Severity;
use FreeSense\System\BootEnvironments\AutomaticEnvironments;
use FreeSense\System\BootEnvironments\BootEnvironmentProperties;
use FreeSense\System\BootEnvironments\BootEnvironmentService;
use FreeSense\System\BootEnvironments\BootEnvironmentSettings;
use FreeSense\System\BootEnvironments\BootHealthCheck;
use FreeSense\System\BootEnvironments\BootHealthProbe;
use FreeSense\System\BootEnvironments\EnvironmentUpdate;
use FreeSense\System\CommandOutput;
use FreeSense\System\Packages\PackageCatalog;
use FreeSense\System\Packages\PackageRepositoryFiles;
use FreeSense\Validation\InvalidField;

/*
 * Boot environment settings (system/bootenv, 1.2 names), the freesense:* metadata, retention, the package step of an update
 * (freesense-be update) and the first-boot health check with its automatic rollback, all against a fake bectl and zfs.
 */
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function bhCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

/** bectl and zfs over one in-memory pool `tank`: flags N (now), R (reboot), T (once) and the freesense:* properties. */
final class FakeZfsBe {
	/** @var list<list<string>> */
	public array $ran = [];
	/** @var array<string,string> name => flags */
	public array $flags = ['default' => 'NR'];
	/** @var array<string,array<string,string>> */
	public array $props = [];
	/** @var array<string,string> name => mountpoint */
	public array $mounted = [];
	public bool $failSet = false;

	public function __invoke(array $argv, int $max = 0, ?array $environment = null): CommandOutput {
		$this->ran[] = $argv;
		if ($argv[0] === '/sbin/zfs') {
			return match ($argv[1]) {
				'list' => new CommandOutput(0, "tank/ROOT/default\n"),
				'get' => $this->get($argv),
				'set' => $this->set($argv),
				'inherit' => $this->inherit($argv),
			};
		}
		bhCheck($argv[0] === '/sbin/bectl', 'Only bectl and zfs run.');
		switch ($argv[1]) {
			case 'list':
				$out = '';
				foreach ($this->flags as $name => $flags) {
					$out .= "$name\t" . ($flags === '' ? '-' : $flags) . "\t" . (str_contains($flags, 'N') ? '/' : '-') . "\t10M\t2026-11-01 10:00\n";
				}
				return new CommandOutput(0, $out);
			case 'create':
				bhCheck($argv[2] === '-r', 'Clones are recursive.');
				$this->flags[end($argv)] = '';
				return new CommandOutput(0, '');
			case 'destroy':
				unset($this->flags[end($argv)], $this->props[end($argv)]);
				return new CommandOutput(0, '');
			case 'mount':
				$this->mounted[$argv[2]] = $argv[3];
				@mkdir($argv[3] . '/etc', 0700, true);
				file_put_contents($argv[3] . '/etc/version', "2.0.1-DEVELOPMENT\n");
				return new CommandOutput(0, '');
			case 'umount':
				$name = end($argv);
				if (isset($this->mounted[$name])) {
					@unlink($this->mounted[$name] . '/etc/version');
					@rmdir($this->mounted[$name] . '/etc');
				}
				unset($this->mounted[$name]);
				return new CommandOutput(0, '');
			case 'activate':
				$name = end($argv);
				if ($argv[2] === '-t') {
					$this->flags[$name] .= 'T';
				} else {
					foreach ($this->flags as $each => $flags) {
						$this->flags[$each] = str_replace(['R', 'T'], '', $flags);
					}
					$this->flags[$name] .= 'R';
				}
				return new CommandOutput(0, '');
		}
		throw new RuntimeException('Unexpected bectl call.');
	}

	private function get(array $argv): CommandOutput {
		bhCheck(end($argv) === 'tank/ROOT' && in_array('-d', $argv, true) && in_array('local', $argv, true),
			'Properties are read at depth 1 of the boot environment root, local values only.');
		$out = "tank/ROOT\tfreesense:health\tignored\n";
		foreach ($this->props as $name => $values) {
			foreach ($values as $key => $value) {
				$out .= "tank/ROOT/$name\tfreesense:$key\t$value\n";
			}
		}
		return new CommandOutput(0, $out . "tank/ROOT/default\tfreesense:bogus\tx\n");
	}

	private function set(array $argv): CommandOutput {
		if ($this->failSet) {
			return new CommandOutput(1, '');
		}
		[$key, $value] = explode('=', substr($argv[2], strlen('freesense:')), 2);
		$this->props[substr($argv[3], strlen('tank/ROOT/'))][$key] = $value;
		return new CommandOutput(0, '');
	}

	private function inherit(array $argv): CommandOutput {
		unset($this->props[substr($argv[3], strlen('tank/ROOT/'))][substr($argv[2], strlen('freesense:'))]);
		return new CommandOutput(0, '');
	}
}

$refuses = static function (callable $run, string $class, string $contains = ''): void {
	try {
		$run();
	} catch (Throwable $error) {
		bhCheck($error instanceof $class && ($contains === '' || str_contains($error->getMessage(), $contains)), 'Unexpected refusal ' . $error::class . ': ' . $error->getMessage());
		return;
	}
	throw new RuntimeException("Expected $class.");
};
$xml = static fn(string $bootenv): DOMDocument => (static function () use ($bootenv): DOMDocument {
	$document = new DOMDocument();
	$document->loadXML('<freesense format="2.0"><system><hostname>fw</hostname>' . $bootenv . '</system></freesense>');
	return $document;
})();

// 1. Settings: 1.2 element names, defaults, clamping and validation.
$defaults = BootEnvironmentSettings::read($xml(''));
bhCheck($defaults->enabled && $defaults->automaticRollback && $defaults->retentionAuto === 3 && $defaults->healthTimeout === 300, 'Absent settings read as the 1.2 defaults.');
$stored =
	BootEnvironmentSettings::read(
	$xml(
	'<bootenv><enabled>false</enabled><automatic_rollback>false</automatic_rollback><retention_auto>7</retention_auto><health_timeout>120</health_timeout></bootenv>'));
bhCheck(!$stored->enabled && !$stored->automaticRollback && $stored->retentionAuto === 7 && $stored->healthTimeout === 120, 'Stored 1.2 values are read.');
$odd = BootEnvironmentSettings::read($xml('<bootenv><enabled>yes</enabled><retention_auto>0</retention_auto><health_timeout>5000</health_timeout></bootenv>'));
bhCheck($odd->enabled && $odd->retentionAuto === 1 && $odd->healthTimeout === 900, 'Only "false" turns a switch off; numbers are clamped as the 1.2 script did.');
$bad = BootEnvironmentSettings::read($xml('<bootenv><retention_auto>x</retention_auto><health_timeout></health_timeout></bootenv>'));
bhCheck($bad->retentionAuto === 3 && $bad->healthTimeout === 300, 'Unreadable numbers fall back to the defaults.');
$document = $xml('<bootenv><other>keep</other></bootenv>');
$draft = BootEnvironmentSettings::draft($document);
$saved = BootEnvironmentSettings::replace($document, $draft['revision'], ['enabled' => false, 'automatic_rollback' => true, 'retention_auto' => 5, 'health_timeout' => 600]);
bhCheck($saved['enabled'] === false && $saved['retention_auto'] === 5
	&& str_contains($document->saveXML(),
	'<bootenv><other>keep</other><enabled>false</enabled><automatic_rollback>true</automatic_rollback><retention_auto>5</retention_auto><health_timeout>600</health_timeout></bootenv>'),
	'Saving writes the four 1.2 elements as text and keeps other children.');
$refuses(fn() => BootEnvironmentSettings::replace($document, $draft['revision'],
	['enabled' => true, 'automatic_rollback' => true, 'retention_auto' => 3, 'health_timeout' => 300]), DomainException::class, 'changed');
$fresh = BootEnvironmentSettings::draft($document)['revision'];
$refuses(fn() => BootEnvironmentSettings::replace($document, $fresh,
	['enabled' => true, 'automatic_rollback' => true, 'retention_auto' => 11, 'health_timeout' => 300]), InvalidField::class, '1 to 10');
$refuses(fn() => BootEnvironmentSettings::replace($document, $fresh,
	['enabled' => true, 'automatic_rollback' => true, 'retention_auto' => 3, 'health_timeout' => 59]), InvalidField::class, '60 to 900');

// 2. Properties: one zfs get at depth 1, unknown keys and the root itself left out; set and clear by fixed vectors.
$fake = new FakeZfsBe();
$properties = new BootEnvironmentProperties($fake(...));
$fake->props = ['default' => ['health' => 'healthy', 'version' => '2.0.0']];
bhCheck($properties->root() === 'tank/ROOT' && $properties->all() === ['default' => ['health' => 'healthy', 'version' => '2.0.0']], 'Properties are read per environment.');
$properties->set('default', 'description', 'before the firewall change');
bhCheck(end($fake->ran) === ['/sbin/zfs', 'set', 'freesense:description=before the firewall change', 'tank/ROOT/default'], 'A property is set with one vector.');
$properties->clear('default', 'description');
bhCheck(end($fake->ran) === ['/sbin/zfs', 'inherit', 'freesense:description', 'tank/ROOT/default']
	&& !isset($properties->of('default')['description']), 'A property is cleared with zfs inherit.');
$refuses(fn() => $properties->set('default', 'mountpoint', 'x'), InvalidArgumentException::class);
$refuses(fn() => $properties->set('default', 'health', "a\nb"), InvalidArgumentException::class);
$refuses(fn() => $properties->set('../x', 'health', 'ok'), InvalidArgumentException::class);
$noZfs = new BootEnvironmentProperties(static fn(): CommandOutput => new CommandOutput(1, ''));
bhCheck($noZfs->root() === null && $noZfs->all() === [], 'Without a ZFS root there is no metadata.');

// 3. Preparing an update clone and retention.
$service = new BootEnvironmentService($fake(...));
$automatic = new AutomaticEnvironments($service, $properties, static fn(): int => 1795000000);
$prepared = $automatic->prepare(new BootEnvironmentSettings(true, true, 3, 180));
$name = $prepared['name'];
bhCheck($name === 'update-' . gmdate('Ymd-His', 1795000000) && $prepared['rollback'] === 'default' && $fake->props[$name] === ['origin' => 'automatic',
	'created' => gmdate('Y-m-d\TH:i:s\Z', 1795000000), 'health' => 'preparing', 'rollback' => 'default', 'verifydeadline' => '180'], 'The clone is marked for the update.');
$fake->failSet = true;
$refuses(fn() => $automatic->prepare(new BootEnvironmentSettings()), RuntimeException::class, 'could not be prepared');
bhCheck(count($fake->flags) === 2, 'A clone whose marks cannot be written is destroyed again.');
$fake->failSet = false;

// 4. The package step: mount, chroot mounts, pkg -c, version, unmount, pending, activate once.
$mountRoot = sys_get_temp_dir() . '/fs20-beupd-' . bin2hex(random_bytes(6));
$said = [];
$commands = [];
$exit = 0;
$runner = static function (array $argv) use (&$commands, &$exit, $fake): int {
	$commands[] = $argv;
	bhCheck(isset($fake->mounted[array_key_last($fake->mounted)]), 'pkg runs while the clone is mounted.');
	return $exit;
};
$catalog = new PackageCatalog($fake(...), new PackageRepositoryFiles());
// The chroot needs devfs and the file repository (here a lab directory outside the clone); https repositories need nothing.
$repoRoot = sys_get_temp_dir() . '/fs20-berepos-' . bin2hex(random_bytes(6));
mkdir($repoRoot . '/conf', 0700, true);
mkdir($repoRoot . '/medium', 0700);
file_put_contents($repoRoot . '/conf/FreeSense.conf', "FreeSense: {
	url: \"file://$repoRoot/medium\",
	signature_type: \"none\",
	enabled: yes
}
"
	. "FreeSense-net: {
	url: \"https://pkg.example.invalid/x\",
	enabled: yes
}
FreeSense-off: {
	url: \"file:///nowhere\",
	enabled: no
}
");
$mounts = [];
$chrootCommand = static function (array $argv, int $max) use (&$mounts): CommandOutput {
	if ($argv[0] === FreeSense\System\BootEnvironments\ChrootMounts::MOUNT) {
		$mounts[end($argv)] = $argv;
	} else {
		bhCheck($argv[0] === FreeSense\System\BootEnvironments\ChrootMounts::UMOUNT, 'Only mount and umount prepare the chroot.');
		unset($mounts[end($argv)]);
	}
	return new CommandOutput(0, '');
};
$chroot = new FreeSense\System\BootEnvironments\ChrootMounts($chrootCommand(...), new FreeSense\System\Packages\SystemRepositories($repoRoot . '/conf'));
bhCheck($chroot->repositoryDirectories() === ["$repoRoot/medium"], 'Only enabled file repositories are mounted into the chroot.');
$runner = static function (array $argv) use (&$commands, &$exit, $fake, &$mounts, $repoRoot): int {
	$commands[] = $argv;
	$root = $argv[4];
	bhCheck(isset($fake->mounted[array_key_last($fake->mounted)]), 'pkg runs while the clone is mounted.');
	bhCheck(($mounts["$root/dev"] ?? null) === ['/sbin/mount', '-t', 'devfs', 'devfs', "$root/dev"]
		&& ($mounts["$root$repoRoot/medium"] ?? null) === ['/sbin/mount', '-t', 'nullfs', '-o', 'ro', "$repoRoot/medium", "$root$repoRoot/medium"],
		'devfs and the read-only file repository are mounted inside the clone while pkg runs.');
	return $exit;
};
$updater = new EnvironmentUpdate($service, $properties, $catalog, $runner, static function (string $line) use (&$said): void { $said[] = $line; }, $chroot, $mountRoot);
bhCheck($updater->run($name) === 0, 'The package step succeeds.');
bhCheck($commands === [[PackageCatalog::PKG, '-o', 'REPOS_DIR=' . (new PackageRepositoryFiles())->reposDirectories(false), '-c', "$mountRoot/$name", 'upgrade', '-y', '-U']],
	'pkg upgrades inside the mounted clone (chroot, so install scripts run there) from the system repositories only.');
bhCheck($mounts === [], 'The chroot mounts are taken down after pkg.');
bhCheck($fake->mounted === [] && $fake->props[$name]['health'] === 'pending' && $fake->props[$name]['version'] === '2.0.1-DEVELOPMENT'
	&& $fake->flags[$name] === 'T' && $fake->flags['default'] === 'NR',
	'The clone is unmounted, pending, versioned and used for the next boot only; the running one stays the default.');
bhCheck(str_contains(end($said), 'next boot only'), 'The log says what happens next.');
$refuses(fn() => $updater->run($name), DomainException::class, 'not prepared');
$second = $automatic->prepare(new BootEnvironmentSettings());
$exit = 1;
bhCheck($updater->run($second['name']) === 1 && $fake->props[$second['name']]['health'] === 'failed' && $fake->flags[$second['name']] === '' && $fake->mounted === [],
	'A failed upgrade leaves the clone inactive, unmounted and marked failed.');
$failingChroot = new FreeSense\System\BootEnvironments\ChrootMounts(static function (array $argv) use (&$mounts): CommandOutput {
	if ($argv[0] === '/sbin/mount' && in_array('nullfs', $argv, true)) {
		return new CommandOutput(1, '');
	}
	if ($argv[0] === '/sbin/mount') {
		$mounts[end($argv)] = true;
	} else {
		unset($mounts[end($argv)]);
	}
	return new CommandOutput(0, '');
}, new FreeSense\System\Packages\SystemRepositories($repoRoot . '/conf'));
$third = $automatic->prepare(new BootEnvironmentSettings());
$commands = [];
$broken = new EnvironmentUpdate($service, $properties, $catalog, $runner, static function (string $line) use (&$said): void { $said[] = $line; }, $failingChroot, $mountRoot);
bhCheck($broken->run($third['name']) !== 0 && $commands === [] && $mounts === [] && $fake->props[$third['name']]['health'] === 'failed' && $fake->mounted === [],
	'A chroot that cannot be prepared runs no pkg, takes devfs down again and fails the job.');
$service->destroy($third['name']);
exec('rm -rf ' . escapeshellarg($repoRoot) . ' ' . escapeshellarg($mountRoot));
@rmdir($mountRoot);

// 5. Retention keeps retention_auto - 1 old automatic environments before a new clone; pending, in-use and manual ones stay.
$fake->props[$name]['created'] = '2026-01-01T00:00:00Z';
$fake->flags[$name] = '';
$fake->props[$name]['health'] = 'healthy';
$fake->flags['manual'] = '';
$fake->props['manual'] = ['origin' => 'manual'];
$fake->flags['waiting'] = '';
$fake->props['waiting'] = ['origin' => 'automatic', 'health' => 'pending', 'created' => '2020-01-01T00:00:00Z'];
bhCheck($automatic->prune(1) === [$name] && isset($fake->flags[$second['name']], $fake->flags['manual'], $fake->flags['waiting']),
	'The oldest settled automatic environment goes first.');
bhCheck($automatic->prune(0) === [$second['name']] && $automatic->prune(0) === [], 'Retention never touches pending, manual or running environments.');

// 6. The first boot: confirm after three passing probes.
$notices = [];
$reboots = 0;
$now = 1795000000;
$probeResults = [];
$check = static function (array $results, int $interval = 20) use ($service, $properties, &$notices, &$reboots, &$now, &$probeResults): BootHealthCheck {
	$probeResults = $results;
	return new BootHealthCheck($service, $properties, static function () use (&$probeResults): array { return array_shift($probeResults) ?? ['still down']; },
		static function (int $seconds) use (&$now): void { $now += $seconds; }, static function () use (&$now): int { return $now; },
		static function () use (&$reboots): void { ++$reboots; }, static function (Severity $severity, string $subject,
			string $body) use (&$notices): void { $notices[] = [$severity, $subject]; }, $interval);
};
$fake->flags = ['old' => 'R', 'new' => 'N'];
$fake->props = ['new' => ['origin' => 'automatic', 'health' => 'pending', 'rollback' => 'old', 'verifydeadline' => '120']];
bhCheck($check([['booting'], [], [], []])->run(new BootEnvironmentSettings()) === 'confirmed', 'Three passes in a row confirm the environment.');
bhCheck($fake->flags['new'] === 'NR' && $fake->flags['old'] === '' && $fake->props['new']['health'] === 'healthy' && !isset($fake->props['new']['rollback'])
	&& isset($fake->props['new']['lastboot']) && $notices === [] && $reboots === 0, 'The confirmed environment is used for every boot and marked healthy.');
bhCheck($check([])->run(new BootEnvironmentSettings()) === 'nothing-pending', 'A healthy environment is not checked again.');

// 7. A failing first boot rolls back once, with a notice; a second failure does not loop.
$fake->flags = ['old' => 'R', 'new' => 'N'];
$fake->props = ['new' => ['origin' => 'automatic', 'health' => 'pending', 'rollback' => 'old', 'verifydeadline' => '60']];
$start = $now;
bhCheck($check([['The WebUI is enabled but does not run.'], [], ['x'], [], []])->run(new BootEnvironmentSettings()) === 'rolled-back',
	'A probe that never passes three times rolls back.');
bhCheck($now - $start <= 60 && $fake->flags['old'] === 'R' && $fake->props['new']['health'] === 'failed' && $fake->props['new']['rollbackattempted'] === 'yes'
	&& $fake->props['new']['announced'] === 'yes' && $reboots === 1 && count($notices) === 1 && $notices[0][0] === Severity::Error
		&& str_contains($notices[0][1], 'rolled back to boot environment old'),
	'The rollback activates the old environment, marks the failure, raises one notice and restarts within the deadline.');
$fake->props['new']['health'] = 'pending';
unset($fake->props['new']['announced']);
bhCheck($check([])->run(new BootEnvironmentSettings()) === 'failed' && $reboots === 1 && count($notices) === 2 && str_contains($notices[1][1], 'failed its health check'),
	'An environment that was already rolled back once is not rolled back again.');
$fake->props = ['new' => ['origin' => 'automatic', 'health' => 'pending']];
bhCheck($check([])->run(new BootEnvironmentSettings()) === 'failed' && $reboots === 1, 'Without a rollback target the failure is reported only.');

// 8. Automatic rollback off: confirmed without waiting (1.2 behaviour). Abandoned one-time boots are marked failed.
$fake->flags = ['old' => 'R', 'new' => 'N'];
$fake->props = ['new' => ['origin' => 'automatic', 'health' => 'pending', 'rollback' => 'old']];
bhCheck($check([['down']])->run(new BootEnvironmentSettings(true, false)) === 'confirmed-unchecked' && $fake->props['new']['health'] === 'healthy'
	&& $fake->flags['new'] === 'NR', 'With rollback off the first boot is confirmed at once.');
$notices = [];
$fake->flags = ['old' => 'NR', 'new' => ''];
$fake->props = ['new' => ['origin' => 'automatic', 'health' => 'pending', 'rollback' => 'old']];
bhCheck($check([])->run(new BootEnvironmentSettings()) === 'nothing-pending' && $fake->props['new']['health'] === 'failed' && count($notices) === 1
	&& str_contains($notices[0][1], 'did not start'),
	'A pending environment whose one-time boot was used up without reaching the check is marked failed.');
$fake->flags = ['old' => 'NR', 'new' => 'T'];
$fake->props = ['new' => ['origin' => 'automatic', 'health' => 'pending']];
$check([])->run(new BootEnvironmentSettings());
bhCheck($fake->props['new']['health'] === 'pending', 'A pending environment still set for the next boot is left alone.');
bhCheck((new BootHealthCheck(new BootEnvironmentService(static fn(): CommandOutput => new CommandOutput(1, '')), $properties,
	static fn(): array => [], static function (int $s): void {},
	static fn(): int => 0, static function (): void {}, static function (): void {}))->run(new BootEnvironmentSettings()) === 'not-zfs', 'UFS has nothing to check.');

// 9. The probe reads configuration, packet filter and WebUI state without changing anything.
$dir = sys_get_temp_dir() . '/fs20-behealth-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->initialize();
	$store->save('<freesense format="2.0"><system><hostname>fw</hostname></system></freesense>');
	$answers = ['/sbin/pfctl -s info' => [0, "Status: Enabled for 0 days\n"], '/sbin/pfctl -s rules' => [0, "pass all\n"],
		BootHealthProbe::MANAGEMENT . ' webui-status' => [0, "state=active\nrunning=yes\n"]];
	$seen = [];
	$probe = new BootHealthProbe($store, static function (array $argv, int $max) use (&$answers, &$seen): CommandOutput {
		$seen[] = $argv;
		[$code, $out] = $answers[implode(' ', $argv)];
		return new CommandOutput($code, $out);
	});
	bhCheck($probe() === [] && count($seen) === 3, 'A healthy system passes.');
	$answers['/sbin/pfctl -s info'] = [0, "Status: Disabled\n"];
	$answers[BootHealthProbe::MANAGEMENT . ' webui-status'] = [0, "state=active\nrunning=no\n"];
	bhCheck($probe() === ['The packet filter is not enabled with a rule set.', 'The WebUI is enabled but does not run.'], 'Each failing part is named.');
	$answers['/sbin/pfctl -s info'] = [0, "Status: Enabled\n"];
	$answers[BootHealthProbe::MANAGEMENT . ' webui-status'] = [0, "state=disabled\nrunning=no\n"];
	bhCheck($probe() === [], 'A WebUI the administrator disabled is not a failure.');

	// 10. The page: health, version, origin and description columns; pending environments cannot be destroyed or renamed.
	$fake->flags = ['default' => 'NR', 'update-x' => 'T'];
	$fake->props = ['update-x' => ['origin' => 'automatic', 'health' => 'pending', 'version' => '2.0.1'], 'default' => ['description' => 'factory']];
	$rows = array_column((new BootEnvironmentPage($service, $properties))->read($store, $store->document(), '/api/v1/system/boot-environments')
		->packet()['body']['data']['environments'], null, 'name');
	bhCheck($rows['update-x']['health'] === 'pending' && $rows['update-x']['version'] === '2.0.1' && $rows['update-x']['origin'] === 'automatic'
		&& $rows['update-x']['canRename'] === false
		&& $rows['update-x']['canDestroy'] === false && $rows['default']['description'] === 'factory' && $rows['default']['health'] === null, 'The list carries the 1.2 metadata.');

	// 10b. The 1.2 description: set, shown, cleared with an empty text.
	$describe = static function (string $text) use ($store, $service, $properties): array {
		$form = \FreeSense\Http\Update\BootEnvironmentForm::Describe;
		$values = FormInput::read(['CONTENT_TYPE' => 'application/json'], $form->schema(), json_encode(['name' => 'default', 'description' => $text], JSON_THROW_ON_ERROR));
		return $form->execute($store, $values, static fn() => null, $service, $properties);
	};
	bhCheck($describe('lab baseline')['message'] === 'Description saved.' && $fake->props['default']['description'] === 'lab baseline',
		'The description is stored as freesense:description.');
	$describe('');
	bhCheck(!isset($fake->props['default']['description']), 'An empty description removes it.');

	// 10c. The 1.2 one-way rule: an older release is shown locked and cannot be activated; same-release builds stay bootable.
	$lock = new FreeSense\System\BootEnvironments\ReleaseLock('2.0.0-DEVELOPMENT');
	$row = static fn(string $name, bool $now = false): FreeSense\System\BootEnvironments\BootEnvironment =>
		new FreeSense\System\BootEnvironments\BootEnvironment($name, $now, false, false, null, '1M', '2026-11-01 10:00', null);
	bhCheck(FreeSense\System\BootEnvironments\ReleaseLock::release('1.2.0.a.20260101.0100') === [1, 2] && FreeSense\System\BootEnvironments\ReleaseLock::release('x') === null
		&& $lock->locks($row('old'), '1.2.0-DEVELOPMENT') && !$lock->locks($row('same'), '2.0.0-DEVELOPMENT') && !$lock->locks($row('build'), '2.0.0.a.20260101.0100')
		&& !$lock->locks($row('newer'), '2.1.0') && !$lock->locks($row('unknown'), null) && !$lock->locks($row('running', true), '1.2.0')
		&& str_contains((string)$lock->refusal($row('old'), '1.2.0-DEVELOPMENT'), 'older release (1.2.0-DEVELOPMENT)'), 'The release lock follows the 1.2 rule.');
	$fake->flags = ['default' => 'NR', 'old12' => ''];
	$fake->props = ['old12' => ['version' => '1.2.0-DEVELOPMENT']];
	$lockedRows = array_column((new BootEnvironmentPage($service, $properties, $lock))
		->read($store, $store->document(), '/api/v1/system/boot-environments')->packet()['body']['data']['environments'], null, 'name');
	bhCheck($lockedRows['old12']['locked'] === true && $lockedRows['default']['locked'] === false, 'The list marks the older release locked.');
	$activate = static function (string $mode) use ($store, $service, $properties, $lock): array {
		$form = \FreeSense\Http\Update\BootEnvironmentForm::Activate;
		$values = FormInput::read(['CONTENT_TYPE' => 'application/json'], $form->schema(), json_encode(['name' => 'old12', 'mode' => $mode], JSON_THROW_ON_ERROR));
		return $form->execute($store, $values, static fn() => null, $service, $properties, $lock);
	};
	foreach (['next', 'once'] as $mode) {
		try {
			$activate($mode);
			throw new RuntimeException('Expected the older release to be refused.');
		} catch (FormError $error) {
			bhCheck($error->status === 409 && str_contains($error->getMessage(), 'older release')
				&& $fake->flags['old12'] === '', "Activate ($mode) of an older release is refused and changes nothing.");
		}
	}

	// 11. The Settings tab: reader, command, grant and registration.
	$settingsRead = (new BootEnvironmentSettingsPage())->read($store, $store->document(), BootEnvironmentSettingsForm::PATH)->packet();
	bhCheck($settingsRead['status'] === 200 && $settingsRead['body']['data']['retention_auto'] === 3
		&& is_string($settingsRead['body']['data']['revision']), 'The settings reader serves the draft.');
	$form = BootEnvironmentSettingsForm::Save;
	bhCheck(ManagementRouter::systemCommands()[$form->value] === $form
		&& array_keys($form->schema()['fields']) === ['revision', 'enabled', 'automatic_rollback', 'retention_auto', 'health_timeout'],
		'The settings command is registered with the 1.2 field order.');
	$submit = static function (array $body, ?Closure $authorize = null) use ($form, $store): array {
		$values = FormInput::read(['CONTENT_TYPE' => 'application/json'], $form->schema(), json_encode($body, JSON_THROW_ON_ERROR));
		return $form->execute($store, $values, $authorize ?? static fn() => null);
	};
	$revision = $settingsRead['body']['data']['revision'];
	$result = $submit(['revision' => $revision, 'enabled' => true, 'automatic_rollback' => false, 'retention_auto' => 4, 'health_timeout' => 90]);
	bhCheck($result['automatic_rollback'] === false && BootEnvironmentSettings::read($store->document())->healthTimeout === 90, 'Saving persists the settings.');
	try {
		$submit(['revision' => $result['revision'], 'enabled' => true, 'automatic_rollback' => true, 'retention_auto' => 0, 'health_timeout' => 90]);
		throw new RuntimeException('Expected a refusal.');
	} catch (FormError $error) {
		bhCheck($error->status === 422 && isset($error->fields['retention_auto']), 'An out-of-range number is refused on its field.');
	}
	try {
		$submit(['revision' => $result['revision'], 'enabled' => true, 'automatic_rollback' => true, 'retention_auto' => 3, 'health_timeout' => 90],
			static fn() => throw new FormError(403, 'forbidden', 'No.'));
		throw new RuntimeException('Expected a refusal.');
	} catch (FormError $error) {
		bhCheck($error->status === 403 && BootEnvironmentSettings::read($store->document())->retentionAuto === 4, 'A refused grant changes nothing.');
	}
} finally {
	foreach (glob($dir . '/{,.}*', GLOB_BRACE) ?: [] as $file) {
		is_file($file) && unlink($file);
	}
	foreach (glob($dir . '/*', GLOB_ONLYDIR) ?: [] as $sub) {
		foreach (glob($sub . '/{,.}*', GLOB_BRACE) ?: [] as $file) {
			is_file($file) && unlink($file);
		}
		@rmdir($sub);
	}
	@rmdir($dir);
}
echo "Boot environment health checks passed.\n";
