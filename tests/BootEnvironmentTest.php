<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Update\BootEnvironmentForm;
use FreeSense\Http\Update\BootEnvironmentPage;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\ManagementRouter;
use FreeSense\System\BootEnvironments\BectlListParser;
use FreeSense\System\BootEnvironments\BootEnvironmentName;
use FreeSense\System\BootEnvironments\BootEnvironmentService;
use FreeSense\System\CommandOutput;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function beCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

/** A fake bectl over an in-memory list: records every argument vector and applies the change the way bectl does. */
final class FakeBectl {
	/** @var list<list<string>> */
	public array $ran = [];
	public bool $zfs = true;
	public bool $failChanges = false;
	public bool $ignoreChanges = false;
	/** @var array<string,array{string,string}> name => [flags, created] */
	public array $list = ['default' => ['NR', '2026-10-01 08:00'], 'before-upgrade' => ['-', '2026-11-02 09:30'], 'old' => ['-', '2026-09-01 10:00']];
	public string $raw = '';

	public function __invoke(array $argv, int $max): CommandOutput {
		$this->ran[] = $argv;
		beCheck($argv[0] === '/sbin/bectl', 'Only /sbin/bectl is run.');
		if (!$this->zfs) {
			return new CommandOutput(1, '');
		}
		if ($argv[1] === 'list') {
			beCheck($argv === ['/sbin/bectl', 'list', '-H'], 'The list uses the scripted form.');
			if ($this->raw !== '') {
				return new CommandOutput(0, $this->raw);
			}
			$out = '';
			foreach ($this->list as $name => [$flags, $created]) {
				$out .= "$name\t$flags\t" . (str_contains($flags, 'N') ? '/' : '-') . "\t1.25G\t$created\n";
			}
			return new CommandOutput(0, $out);
		}
		if ($this->failChanges) {
			return new CommandOutput(1, '');
		}
		if ($this->ignoreChanges) {
			return new CommandOutput(0, '');
		}
		switch ($argv[1]) {
			case 'create':
				$this->list[end($argv)] = ['-', '2026-11-27 12:00'];
				break;
			case 'rename':
				$this->list[$argv[3]] = $this->list[$argv[2]];
				unset($this->list[$argv[2]]);
				break;
			case 'destroy':
				unset($this->list[end($argv)]);
				break;
			case 'activate':
				$name = end($argv);
				$flag = $argv[2] === '-t' ? 'T' : ($argv[2] === '-T' ? 'cancel' : 'R');
				foreach ($this->list as $each => [$flags, $created]) {
					$flags = str_replace('-', '', $flags);
					if ($flag === 'R') {
						$flags = str_replace(['R', 'T'], '', $flags);
					}
					if ($each === $name) {
						$flags = $flag === 'cancel' ? str_replace('T', '', $flags) : $flags . $flag;
					}
					$this->list[$each] = [$flags === '' ? '-' : $flags, $created];
				}
				break;
		}
		return new CommandOutput(0, '');
	}

	/** @return list<list<string>> the argument vectors that changed something */
	public function changes(): array {
		return array_values(array_filter($this->ran, static fn(array $argv): bool => $argv[1] !== 'list'));
	}
}

$refuses = static function (callable $run, string $class, string $contains = '') {
	try {
		$run();
	} catch (Throwable $error) {
		beCheck($error instanceof $class && ($contains === '' || str_contains($error->getMessage(), $contains)), 'Unexpected refusal: ' . $error::class . ' ' . $error->getMessage());
		return $error;
	}
	throw new RuntimeException("Expected $class.");
};

// 1. Names.
foreach (['default', 'a', 'Pre-2026.11_x', str_repeat('a', 64)] as $good) {
	beCheck(BootEnvironmentName::accepts($good), "$good is a valid name.");
}
foreach (['', '-lead', '.lead', '_lead', 'a b', 'a/b', 'a@snap', 'a;b', "a\nb", 'a$(x)', '../x', str_repeat('a', 65), 'ä', "a\0b"] as $bad) {
	beCheck(!BootEnvironmentName::accepts($bad), 'A malformed name is refused: ' . json_encode($bad));
}
$refuses(fn() => BootEnvironmentName::fromInput('name', 'a/b'), InvalidField::class);

// 2. The list parser.
$parser = new BectlListParser();
$rows = $parser->parse("default\tNR\t/\t1.25G\t2026-10-01 08:00\nnext\tT\t-\t120K\t2026-11-02 09:30\tnick\nplain\t-\t-\t0\t2026-11-03 10:00\n\n");
beCheck(count($rows) === 3 && $rows[0]->activeNow && $rows[0]->activeReboot && !$rows[0]->activeOnce && $rows[0]->mountpoint === '/'
	&& $rows[0]->nickname === null, 'Flags N and R are read.');
beCheck($rows[1]->activeOnce && !$rows[1]->activeNow && $rows[1]->nickname === 'nick' && $rows[1]->mountpoint === null
	&& $rows[1]->spaceBytes() === 122880, 'T, nickname, and sizes are read.');
beCheck($rows[0]->spaceBytes() === 1342177280 && $rows[2]->spaceBytes() === 0 && $rows[0]->createdAt() === strtotime('2026-10-01 08:00')
	&& !$rows[2]->activeNow && !$rows[2]->inUse() && $rows[0]->inUse(), 'Space and date columns convert.');
foreach (["x y\tNR\t/\t1G\tt", "a\tZ\t/\t1G\tt", "a\tN\t/\t1G", "a\tN\t/\t1G\tt\tn\textra", "a\tN\t/\t1G\tt\na\t-\t-\t1G\tt", "a\tN\t/\t1G\tbad\x07"] as $bad) {
	$refuses(fn() => $parser->parse($bad), UnexpectedValueException::class);
}
beCheck($parser->parse('') === [], 'An empty list parses to no rows.');

// 3. ZFS absent: bectl missing, or failing on a UFS root.
$ufs = new FakeBectl();
$ufs->zfs = false;
$service = new BootEnvironmentService($ufs(...));
beCheck($service->environments() === null, 'A failing bectl means no boot environments.');
$missing = new BootEnvironmentService(static fn() => throw new RuntimeException('Cannot start system query.'));
beCheck($missing->environments() === null, 'A missing bectl means no boot environments.');
beCheck(BootEnvironmentService::standard(sys_get_temp_dir() . '/no-zfs-device-' . bin2hex(random_bytes(4)))->environments() === null,
	'Without /dev/zfs bectl is not run: it would load the ZFS module on a UFS installation.');
$refuses(fn() => $service->create('x'), DomainException::class, 'need ZFS');
$refuses(fn() => $service->destroy('old'), DomainException::class, 'need ZFS');
beCheck($ufs->changes() === [], 'Nothing is run to change a system without ZFS.');
$garbled = new FakeBectl();
$garbled->raw = "one line without tabs\n";
$refuses(fn() => (new BootEnvironmentService($garbled(...)))->environments(), RuntimeException::class);

// 4. Create: a clone of the running environment, or of another.
$fake = new FakeBectl();
$service = new BootEnvironmentService($fake(...));
$service->create('fresh');
beCheck($fake->changes() === [['/sbin/bectl', 'create', '-r', 'fresh']], 'Create without a source clones the running environment, recursively.');
$service->create('copy', 'before-upgrade');
beCheck($fake->changes()[1] === ['/sbin/bectl', 'create', '-r', '-e', 'before-upgrade', 'copy'], 'Create from a source names it with -e.');
$before = count($fake->changes());
$refuses(fn() => $service->create('fresh'), InvalidField::class, 'already exists');
$refuses(fn() => $service->create('x', 'nope'), InvalidField::class, 'does not exist');
$refuses(fn() => $service->create('bad name'), InvalidField::class);
$refuses(fn() => $service->create('x', '-e'), InvalidField::class);
$refuses(fn() => $service->create('x', 'old@snap'), InvalidField::class);
beCheck(count($fake->changes()) === $before, 'Refused creations run nothing.');

// 5. Rename.
$service->rename('old', 'older');
beCheck(end($fake->ran) !== null && $fake->changes()[2] === ['/sbin/bectl', 'rename', 'old', 'older'] && isset($fake->list['older'])
	&& !isset($fake->list['old']), 'Rename passes both names.');
$before = count($fake->changes());
$refuses(fn() => $service->rename('default', 'other'), DomainException::class, 'running');
$refuses(fn() => $service->rename('older', 'older'), InvalidField::class, 'different');
$refuses(fn() => $service->rename('older', 'fresh'), InvalidField::class, 'already exists');
$refuses(fn() => $service->rename('ghost', 'x'), InvalidField::class, 'does not exist');
$refuses(fn() => $service->rename('older', 'a b'), InvalidField::class);
beCheck(count($fake->changes()) === $before, 'Refused renames run nothing.');

// 6. Activate: next boot, one time, cancel.
$service->activate('before-upgrade', 'once');
beCheck($fake->changes()[3] === ['/sbin/bectl', 'activate', '-t', 'before-upgrade'] && $fake->list['before-upgrade'][0] === 'T', 'Activate once uses -t.');
$service->activate('before-upgrade', 'cancel-once');
beCheck($fake->changes()[4] === ['/sbin/bectl', 'activate', '-T', 'before-upgrade'] && $fake->list['before-upgrade'][0] === '-', 'Cancelling the one-time boot uses -T.');
$service->activate('fresh', 'next');
beCheck($fake->changes()[5] === ['/sbin/bectl', 'activate', 'fresh'] && $fake->list['fresh'][0] === 'R' && $fake->list['default'][0] === 'N', 'Activate for every boot moves R.');
$refuses(fn() => $service->activate('fresh', 'always'), InvalidField::class);
$refuses(fn() => $service->activate('ghost', 'next'), InvalidField::class, 'does not exist');
$refuses(fn() => $service->activate('--help', 'next'), InvalidField::class);

// 7. Destroy: never the running one or one a later boot uses.
$refuses(fn() => $service->destroy('default'), DomainException::class, 'running');
$refuses(fn() => $service->destroy('fresh'), DomainException::class, 'later boot');
$service->activate('copy', 'once');
$refuses(fn() => $service->destroy('copy'), DomainException::class, 'later boot');
$service->activate('copy', 'cancel-once');
$ranBefore = count($fake->changes());
$refuses(fn() => $service->destroy('ghost'), InvalidField::class);
$refuses(fn() => $service->destroy('a;b'), InvalidField::class);
beCheck(count($fake->changes()) === $ranBefore, 'Refused destroys run nothing.');
$service->destroy('copy');
beCheck(end($fake->ran) === ['/sbin/bectl', 'list', '-H'] && in_array(['/sbin/bectl', 'destroy', '-o', 'copy'], $fake->ran, true)
	&& !isset($fake->list['copy']), 'Destroy removes it and the result is confirmed.');
$rowsNow = $service->environments();
beCheck($service->destroyRefusal($rowsNow[0]) !== null && $service->renameRefusal($rowsNow[0]) !== null, 'The refusal helpers mirror the rules.');

// 8. A failing or ineffective bectl is an error, not a success.
$failing = new FakeBectl();
$failing->failChanges = true;
$refuses(fn() => (new BootEnvironmentService($failing(...)))->create('x'), RuntimeException::class, 'could not be created');
$refuses(fn() => (new BootEnvironmentService($failing(...)))->destroy('old'), RuntimeException::class, 'could not be destroyed');
$ineffective = new FakeBectl();
$ineffective->ignoreChanges = true;
$refuses(fn() => (new BootEnvironmentService($ineffective(...)))->destroy('old'), RuntimeException::class, 'could not be confirmed');
$refuses(fn() => (new BootEnvironmentService($ineffective(...)))->create('x'), RuntimeException::class, 'could not be confirmed');
$crashing = new BootEnvironmentService(static function (array $argv): CommandOutput {
	if ($argv[1] === 'list') {
		return new CommandOutput(0, "old\t-\t-\t1G\t2026-01-01 00:00\n");
	}
	throw new RuntimeException('Cannot start system query.');
});
$refuses(fn() => $crashing->destroy('old'), RuntimeException::class, 'could not be destroyed');

// 9. Command registration and schemas.
foreach (BootEnvironmentForm::cases() as $form) {
	beCheck($form->permission() === ApiPermission::EditBootEnvironments && str_starts_with($form->path(), '/api/v1/system/boot-environments/')
		&& $form->schema()['maxRequestBytes'] === FormInput::limits($form->schema())[0] && $form->schema()['method'] === 'PUT', "{$form->value} is registered under its page.");
}
beCheck(BootEnvironmentForm::Destroy->schema()['confirmation'] !== '' && !isset(BootEnvironmentForm::Create->schema()['confirmation'])
	&& BootEnvironmentForm::Activate->schema()['fields']['mode']['choices'] === ['next', 'once', 'cancel-once']
	&& array_keys(BootEnvironmentForm::Create->schema()['fields']) === ['name', 'source'], 'The schemas carry the fields and the destroy confirmation.');
foreach (BootEnvironmentForm::cases() as $form) {
	beCheck(ManagementRouter::systemCommands()[$form->value] === $form, "{$form->value} is registered with the router.");
}

// 10. Forms against a store: grant check first, refusals mapped to statuses.
$dir = sys_get_temp_dir() . '/fs20-be-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$config = new ConfigurationStore($dir);
	$config->initialize();
	$config->save('<freesense format="2.0"><system><hostname>fw</hostname></system></freesense>');
	$fake = new FakeBectl();
	$service = new BootEnvironmentService($fake(...));
	$submit = static function (BootEnvironmentForm $form, array $body, ?Closure $authorize = null) use ($config, $service): array {
		$values = FormInput::read(['CONTENT_TYPE' => 'application/json'], $form->schema(), json_encode($body, JSON_THROW_ON_ERROR));
		return $form->execute($config, $values, $authorize ?? static fn() => null, $service);
	};
	$reject = static function (callable $run, int $status, ?string $field = null): void {
		try {
			$run();
		} catch (FormError $error) {
			beCheck($error->status === $status && ($field === null || isset($error->fields[$field])), "Unexpected refusal {$error->status}: {$error->getMessage()}");
			return;
		}
		throw new RuntimeException('Expected a refusal.');
	};
	beCheck($submit(BootEnvironmentForm::Create, ['name' => 'a1', 'source' => ''])['message'] === 'Boot environment created.' && isset($fake->list['a1']), 'The create command runs.');
	beCheck($submit(BootEnvironmentForm::Create, ['name' => 'a2', 'source' => 'a1']) !== [] && isset($fake->list['a2']), 'The clone command runs.');
	beCheck($submit(BootEnvironmentForm::Rename, ['name' => 'a2', 'newName' => 'a3'])['message'] === 'Boot environment renamed.'
		&& isset($fake->list['a3']), 'The rename command runs.');
	beCheck($submit(BootEnvironmentForm::Activate, ['name' => 'a3', 'mode' => 'once'])[
		'message'] === 'The boot environment is used for the next boot only.', 'The activate command runs.');
	$reject(fn() => $submit(BootEnvironmentForm::Destroy, ['name' => 'a3']), 409);
	$submit(BootEnvironmentForm::Activate, ['name' => 'a3', 'mode' => 'cancel-once']);
	beCheck($submit(BootEnvironmentForm::Destroy, ['name' => 'a3'])['message'] === 'Boot environment destroyed.' && !isset($fake->list['a3']), 'The destroy command runs.');
	$reject(fn() => $submit(BootEnvironmentForm::Destroy, ['name' => 'default']), 409);
	$reject(fn() => $submit(BootEnvironmentForm::Create, ['name' => 'a1', 'source' => '']), 422, 'name');
	$reject(fn() => $submit(BootEnvironmentForm::Create, ['name' => 'x y', 'source' => '']), 422, 'name');
	$reject(fn() => $submit(BootEnvironmentForm::Rename, ['name' => 'a1', 'newName' => 'default']), 422, 'newName');
	$reject(fn() => $submit(BootEnvironmentForm::Destroy, ['name' => 'ghost']), 422, 'name');
	$changes = count($fake->changes());
	$reject(fn() => $submit(BootEnvironmentForm::Destroy, ['name' => 'a1'], static fn() => throw new FormError(403, 'forbidden', 'No.')), 403);
	beCheck(count($fake->changes()) === $changes && isset($fake->list['a1']), 'A refused grant runs nothing.');
	$fake->failChanges = true;
	$reject(fn() => $submit(BootEnvironmentForm::Destroy, ['name' => 'a1']), 503);
	$fake->failChanges = false;
	$fake->zfs = false;
	$reject(fn() => $submit(BootEnvironmentForm::Create, ['name' => 'zz', 'source' => '']), 409);
	$fake->zfs = true;

	// 11. The page reader.
	$page = new BootEnvironmentPage($service);
	$packet = $page->read($config, $config->document(), BootEnvironmentForm::PATH)->packet();
	$data = $packet['body']['data'];
	$byName = array_column($data['environments'], null, 'name');
	beCheck($packet['status'] === 200 && $data['available'] === true && $data['running'] === 'default' && $byName['default']['activeNow'] === true
		&& $byName['default']['canDestroy'] === false && $byName['default']['canRename'] === false && $byName['a1']['canDestroy'] === true
		&& $byName['a1']['space'] === '1.25G' && $byName['a1']['spaceBytes'] === 1342177280 && $byName['default']['mountpoint'] === '/' && $byName['a1']['mountpoint'] === null
		&& array_key_exists('nickname', $byName['a1']) && is_int($byName['a1']['createdAt']), 'The reader lists the environments with their permissions.');
	beCheck($page->read($config, $config->document(), BootEnvironmentForm::PATH . '/x')->packet()['status'] === 404, 'The reader serves the page path only.');
	$fake->zfs = false;
	$none = $page->read($config, $config->document(), BootEnvironmentForm::PATH)->packet();
	beCheck($none['status'] === 200 && $none['body']['data'] === ['available' => false, 'running' => null, 'environments' => []],
		'A system without ZFS reads as unavailable, not as an error.');
	$fake->zfs = true;
	$fake->raw = "garbage\n";
	beCheck($page->read($config, $config->document(), BootEnvironmentForm::PATH)->packet()['status'] === 503, 'An unreadable list answers 503.');

	// 12. Grants and routes. The default reader runs the real bectl, which is absent here: a UFS-like system.
	$grant = 'page-system-boot-environments';
	beCheck(ApiPermission::BootEnvironments->permits([$grant], []) && ApiPermission::EditBootEnvironments->permits([$grant], [])
		&& !ApiPermission::EditBootEnvironments->permits([$grant], [], true) && !ApiPermission::EditBootEnvironments->permits([$grant, 'user-config-readonly'], [])
		&& !ApiPermission::BootEnvironments->permits(['page-system-update-settings'], [])
		&& ApiPermission::BootEnvironments->permits([$grant], ['system.settings:read']) && !ApiPermission::EditBootEnvironments->permits([$grant], ['system.settings:read'])
		&& !ApiPermission::BootEnvironments->permits([$grant], ['interfaces:read']), 'The page grant, scope and read-only rules govern the page.');
	$secret = str_repeat('E', 43);
	$routeDir = $dir . '/routes';
	mkdir($routeDir, 0700);
	$users = ['reader' => [$grant], 'plain' => ['page-system-update-settings']];
	$xml = '<freesense format="2.0"><system>';
	$keys = '';
	$n = 0;
	foreach ($users as $name => $grants) {
		$xml .= "<user><name>$name</name><scope>user</scope><uid>" . (2000 + $n) . '</uid><priv>page-system-restapi-keys</priv>'
			. implode('', array_map(static fn(string $g): string => "<priv>$g</priv>", $grants)) . '</user>';
		$keys .= '<apitoken><username>' . $name . '</username><id>' . sprintf('%012x', ++$n) . '</id><scopes></scopes><hash>' . hash('sha256', $secret) . '</hash></apitoken>';
	}
	$routeStore = new ConfigurationStore($routeDir);
	$routeStore->initialize();
	$routeStore->save($xml . '</system><restapi><enable/>' . $keys . '</restapi></freesense>');
	$bearer = static fn(string $name): string => 'Bearer fsk_' . sprintf('%012x', array_search($name, array_keys($users), true) + 1) . '_' . $secret;
	$router = new ManagementRouter(dirname(__DIR__) . '/src/usr/local', $routeDir, '', '', 0);
	$call = static function (string $method, string $uri, ?string $user = null, array $extra = []) use ($router, $bearer): array {
		$server = ['HTTP_HOST' => '127.0.0.1', 'REMOTE_ADDR' => '127.0.0.1', 'SERVER_PORT' => 80, 'REQUEST_METHOD' => $method, 'REQUEST_URI' => $uri] + $extra;
		if ($user !== null) {
			$server['HTTP_AUTHORIZATION'] = $bearer($user);
		}
		return $router->dispatch($server)->packet();
	};
	beCheck(ManagementRoute::resolve('/system/boot-environments') === ManagementRoute::Shell
		&& ManagementRoute::resolve('/api/v1/system/boot-environments') === ManagementRoute::CatalogData
		&& ManagementRoute::resolve('/assets/system/boot-environments.js') === ManagementRoute::CatalogAsset, 'The page resolves through the catalogue.');
	beCheck($call('GET', '/system/boot-environments')['status'] === 200 && $call('GET', '/assets/system/boot-environments.js')['status'] === 200,
		'The shell and the module need no credential.');
	beCheck($call('GET', '/api/v1/system/boot-environments')['status'] === 401, 'An unauthenticated read answers 401.');
	$denied = $call('GET', '/api/v1/system/boot-environments', 'plain');
	beCheck($denied['status'] === 403 && !isset($denied['body']['data']), 'A key without the grant answers 403 and no data.');
	$read = $call('GET', '/api/v1/system/boot-environments', 'reader');
	beCheck($read['status'] === 200 && $read['body']['data']['available'] === false && $read['body']['data']['environments'] === [], 'Without bectl the page reads as unavailable.');
	beCheck($call('GET', '/api/v1/system/boot-environments?x=1', 'reader')['status'] === 400, 'The read refuses a query.');
	foreach (BootEnvironmentForm::cases() as $form) {
		$put = $call('PUT', $form->path(), 'plain', ['HTTP_X_FREESENSE_COMMAND' => $form->value, 'HTTP_ORIGIN' => 'http://127.0.0.1', 'CONTENT_TYPE' => 'application/json']);
		beCheck($put['status'] === 403 && !isset($put['body']['data']), "{$form->value} answers 403 without the grant.");
	}
} finally {
	$remove = static function (string $path) use (&$remove): void {
		foreach (glob($path . '/{,.}*', GLOB_BRACE) ?: [] as $file) {
			if (is_dir($file) && !in_array(basename($file), ['.', '..'], true)) {
				$remove($file);
			} elseif (is_file($file)) {
				unlink($file);
			}
		}
		is_dir($path) && rmdir($path);
	};
	$remove($dir);
}
echo "Boot environment checks passed.\n";
