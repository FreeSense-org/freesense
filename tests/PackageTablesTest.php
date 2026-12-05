<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Firewall\Packages\PackageHookDeclaration;
use FreeSense\Firewall\Packages\PackageTables;
use FreeSense\System\CommandOutput;

/*
 * The native helper behind `freesense-pf-table` (planning/package-pf-hook.md): the declared table is the only target, only
 * literal public-or-private unicast addresses are accepted, nothing partly applies, and pfctl gets a private file, never rules.
 */
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function tablesCheck(bool $ok, string $what): void {
	if (!$ok) throw new RuntimeException("Unexpected package table result: $what");
}

function tablesRefused(callable $operation, string $what): void {
	try {
		$operation();
	} catch (InvalidArgumentException) {
		return;
	}
	throw new RuntimeException("Accepted: $what");
}

$prefix = sys_get_temp_dir() . '/freesense-pftable-' . bin2hex(random_bytes(6));
mkdir("$prefix/share/FreeSense/web-packages", 0700, true);
register_shutdown_function(static function () use ($prefix): void {
	foreach (glob("$prefix/share/FreeSense/web-packages/*") ?: [] as $file) @unlink($file);
	foreach (glob("$prefix/*.lock") ?: [] as $file) @unlink($file);
	@rmdir("$prefix/share/FreeSense/web-packages");
	@rmdir("$prefix/share/FreeSense");
	@rmdir("$prefix/share");
	@rmdir($prefix);
});
file_put_contents("$prefix/share/FreeSense/web-packages/bouncer.json", json_encode(['id' => 'bouncer', 'title' => 'Bouncer', 'provider' => 'FreeSense\\Packages\\Bouncer\\Page',
	'pageGrant' => 'page-bouncer', 'area' => 'packages.bouncer', 'operations' => new stdClass(),
	'pfHook' => ['tables' => ['bad' => ['maxEntries' => 5]], 'blocks' => [['table' => 'bad', 'direction' => 'in', 'family' => 'any']]]], JSON_THROW_ON_ERROR));
file_put_contents("$prefix/share/FreeSense/web-packages/plain.json", json_encode(['id' => 'plain', 'title' => 'Plain', 'provider' => 'FreeSense\\Packages\\Plain\\Page',
	'pageGrant' => 'page-plain', 'area' => 'packages.plain', 'operations' => new stdClass()], JSON_THROW_ON_ERROR));

/** An in-memory pf: tables by kernel name; every command is recorded and the table input is read while the file exists. */
$kernel = new class {
	public array $tables = [];
	public array $calls = [];
	public array $perms = [];
	public bool $fail = false;

	public function __invoke(array $argv, int $max): CommandOutput {
		$this->calls[] = implode(' ', array_slice($argv, 1));
		if ($this->fail) return new CommandOutput(1, '');
		if ($argv[0] !== '/sbin/pfctl' || $argv[1] !== '-q') throw new RuntimeException('Unexpected program');
		if ($argv[2] === '-k') return new CommandOutput(0, '');
		[, , , $name, , $verb] = $argv;
		$members = $this->tables[$name] ?? null;
		if ($verb === 'show') return new CommandOutput(0, implode("\n", $members ?? []) . "\n");
		$list = [];
		if (($argv[6] ?? '') === '-f') {
			$this->perms[] = fileperms($argv[7]) & 0777;
			$list = array_values(array_filter(explode("\n", (string)file_get_contents($argv[7]))));
		}
		$this->tables[$name] = match ($verb) {
			'add' => array_values(array_unique([...($members ?? []), ...$list])),
			'delete' => array_values(array_diff($members ?? [], $list)),
			'replace' => $list,
			'flush' => [],
		};
		return new CommandOutput(0, '');
	}
};
$tables = new PackageTables($prefix, $kernel(...), "$prefix/x.lock");
$name = PackageHookDeclaration::tableName('bouncer', 'bad');

$r = $tables->run('bouncer', 'bad', 'add', ['203.0.113.7', '198.51.100.0/24', '2001:db8::1', '2001:DB8:0::2']);
tablesCheck($r['count'] === 4 && $kernel->tables[$name] === ['203.0.113.7', '198.51.100.0/24', '2001:db8::1', '2001:db8::2'], 'add canonical: ' . json_encode($kernel->tables));
tablesCheck($kernel->perms === [0600], 'pfctl reads a private file');
tablesCheck($kernel->calls[0] === "-q -t $name -T add", 'the table is created empty first: ' . $kernel->calls[0]);
foreach ($kernel->calls as $call) {
	tablesCheck(!str_contains($call, '203.0.113') && !str_contains($call, 'pass ') && !str_contains($call, 'anchor'), "an address or a rule on a command line: $call");
}
$r = $tables->run('bouncer', 'bad', 'delete', ['198.51.100.0/24']);
tablesCheck($r['count'] === 3, 'delete');
$r = $tables->run('bouncer', 'bad', 'replace', ['192.0.2.1', '192.0.2.2']);
tablesCheck($kernel->tables[$name] === ['192.0.2.1', '192.0.2.2'] && $r['count'] === 2, 'replace');
tablesCheck($tables->run('bouncer', 'bad', 'count')['count'] === 2 && $tables->show('bouncer', 'bad') === ['192.0.2.1', '192.0.2.2'], 'count and show');
$r = $tables->run('bouncer', 'bad', 'flush');
tablesCheck($r['count'] === 0 && $kernel->tables[$name] === [], 'flush');

// The cap: declared maxEntries (5), counted before the change; nothing partly applies.
$tables->run('bouncer', 'bad', 'add', ['192.0.2.1', '192.0.2.2', '192.0.2.3']);
tablesRefused(static fn() => $tables->run('bouncer', 'bad', 'add', ['192.0.2.4', '192.0.2.5', '192.0.2.6']), 'over the declared size');
tablesCheck(count($kernel->tables[$name]) === 3, 'nothing added when the cap refuses');
tablesRefused(static fn() => $tables->run('bouncer', 'bad', 'replace', ['192.0.2.1', '192.0.2.2', '192.0.2.3', '192.0.2.4', '192.0.2.5', '192.0.2.6']), 'replace over the size');
$tables->run('bouncer', 'bad', 'add', ['192.0.2.1', '192.0.2.4']);
tablesCheck(count($kernel->tables[$name]) === 4, 'known members do not count twice');

// States: only for add, up to 256 addresses; ended in both directions.
$before = count($kernel->calls);
$r = $tables->run('bouncer', 'bad', 'add', ['203.0.113.9'], true);
tablesCheck($r['killed'] === 1 && in_array("-q -k 203.0.113.9", $kernel->calls, true) && in_array("-q -k 0.0.0.0/0 -k 203.0.113.9", $kernel->calls, true), 'states ended');
tablesRefused(static fn() => $tables->run('bouncer', 'bad', 'delete', ['203.0.113.9'], true), 'kill states on delete');

// Only the declared table of an installed package.
foreach ([['plain', 'bad'], ['ghost', 'bad'], ['bouncer', 'other'], ['bouncer', 'Bad'], ['bouncer', 'bad; flush'], ['../x', 'bad'], ['bouncer', '']] as [$package, $table]) {
	tablesRefused(static fn() => $tables->run($package, $table, 'count'), "$package/$table");
}
tablesRefused(static fn() => $tables->run('bouncer', 'bad', 'rdr'), 'an unknown verb');
tablesRefused(static fn() => $tables->run('bouncer', 'bad', 'flush', ['192.0.2.1']), 'addresses with flush');

// Addresses: literals only, never reserved or huge. A refused entry refuses the call.
$calls = count($kernel->calls);
foreach (['0.0.0.0/0', '0.0.0.0', '10.0.0.0/7', '127.0.0.1', '127.1.2.3/32', '169.254.1.1', '224.0.0.1', '239.1.1.1', '255.255.255.255', '240.0.0.1', '::', '::1', '::/0', 'fe80::1', 'ff02::1',
	'::ffff:192.0.2.1', '2000::/2', '::/8', 'fec0::1', '1.2.3.4/33', '1.2.3.4/24', '1.2.3.4 ', ' 1.2.3.4', "1.2.3.4\n5.6.7.8", '1.2.3.4;', 'any', '!1.2.3.4', '<alias>', '{ 1.2.3.4 }',
	'example.com', '1.2.3.4-1.2.3.9', '-f/etc/passwd', '1.2.3.4%em0', 'fe80::1%em0', '0x7f000001', '1.2.3', '2001:db8::/8', '1.2.3.4/8x', ''] as $bad) {
	tablesRefused(static fn() => $tables->run('bouncer', 'bad', 'add', ['192.0.2.50', $bad]), "address: " . json_encode($bad));
}
tablesCheck(count($kernel->calls) === $calls && !in_array('192.0.2.50', $kernel->tables[$name], true), 'a refused address changes nothing and runs nothing');
foreach (['10.0.0.1', '10.0.0.0/8', '172.16.5.0/24', '192.168.1.1', '100.64.0.0/10', '2001:db8::/32', 'fd00::/16', 'fc00::1', '2a00:1450::/29', '3fff::1'] as $good) {
	tablesCheck(PackageTables::accept($good) === $good, "accepted: $good");
}
tablesRefused(static fn() => $tables->run('bouncer', 'bad', 'add', array_fill(0, PackageTables::MAX_CALL + 1, '192.0.2.1')), 'too many addresses');

// A pfctl failure is reported, not hidden.
$kernel->fail = true;
$failed = false;
try {
	$tables->run('bouncer', 'bad', 'count');
} catch (RuntimeException $error) {
	$failed = $error->getMessage() === 'The native packet filter operation failed.';
}
tablesCheck($failed, 'failure swallowed');
$kernel->fail = false;

// The script and its documentation line up with the class.
$script = (string)file_get_contents(dirname(__DIR__) . '/src/usr/local/sbin/freesense-pf-table');
tablesCheck(str_contains($script, 'LocalAdministrator::requireFreeBsd()') && !str_contains($script, 'shell_exec') && !str_contains($script, 'exec(')
	&& !str_contains($script, 'system(') && !str_contains($script, 'passthru') && !str_contains($script, '`'), 'root only and no shell');
$class = (string)file_get_contents(dirname(__DIR__) . '/src/usr/local/FreeSense/lib/Firewall/Packages/PackageTables.php');
tablesCheck(!str_contains($class, 'shell_exec') && !str_contains($class, 'passthru') && substr_count($class, 'proc_open') === 0, 'no shell in the helper class');

echo "Package tables: OK\n";
