<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\Diagnostics\NeighborCommand;
use FreeSense\Network\Diagnostics\MacVendors;
use FreeSense\Network\Diagnostics\NeighborFilter;
use FreeSense\Network\Diagnostics\NeighborNames;
use FreeSense\Network\Diagnostics\NeighborTable;
use FreeSense\Network\Diagnostics\SocketFilter;
use FreeSense\Network\Diagnostics\SocketTable;
use FreeSense\System\CommandOutput;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/FakeNetworkFacts.php';

function checkNeighbors(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

$fixture = static fn(string $name): string => file_get_contents(__DIR__ . "/fixtures/neighbors/$name") ?: throw new RuntimeException("Missing fixture $name");
/** A fake that answers the ARP (inet) and NDP (inet6) tables from fixture rows. */
$facts = static function (array $arp = [], array $ndp = []): FakeNetworkFacts {
	$fake = new FakeNetworkFacts();
	$fake->neighbours = ['inet' => $arp, 'inet6' => $ndp];
	return $fake;
};
$tableOf = static fn(string $name): array => json_decode($fixture($name), true, 8, JSON_THROW_ON_ERROR);
$roles = ['wan' => 'em0', 'lan' => 'em1', 'loopback' => 'lo0'];

/** A recorder standing in for CommandOutput::read: it keeps every argument vector and answers from a script. */
$recorder = static function (array &$calls, callable $answer): Closure {
	return static function (array $argv, ?int $limit = null) use (&$calls, $answer): CommandOutput {
		$calls[] = [$argv, $limit];
		return $answer($argv);
	};
};
$expectRefusal = static function (callable $call, string $class, string $what): void {
	try {
		$call();
	} catch (Throwable $error) {
		checkNeighbors($error instanceof $class, "$what raised " . $error::class . ': ' . $error->getMessage());
		return;
	}
	throw new RuntimeException("$what was accepted.");
};

// 1. ARP: the exact native command, projection of every state, ordering, counts, bounds.
$calls = [];
$arp = new NeighborTable('arp', new NeighborNames(static fn() => new CommandOutput(1, '')), new MacVendors(static fn() => null), $facts($tableOf('arp.json')));
$all = $arp->read(NeighborFilter::fromInput('arp', ['resolve' => 'false'], $roles));
checkNeighbors($all['total'] === 6 && $all['matched'] === 6 && !$all['truncated'] && $all['counts'] === ['dynamic' => 3, 'permanent' => 2, 'incomplete' => 1]
	&& $all['devices'] === ['em1', 'em0'], 'The ARP counts or devices are wrong: ' . json_encode($all['counts']));
checkNeighbors(array_column($all['rows'], 'ip') === ['192.0.2.1', '192.0.2.3', '192.0.2.20', '192.0.2.50', '192.0.2.77', '198.51.100.9'],
	'ARP rows must be ordered by numeric address.');
$byIp = array_column($all['rows'], null, 'ip');
checkNeighbors($byIp['192.0.2.77'] === ['state' => 'incomplete', 'ip' => '192.0.2.77', 'mac' => null, 'device' => 'em1', 'expires' => null, 'type' => 'ethernet']
	&& $byIp['192.0.2.1']['state'] === 'permanent' && $byIp['192.0.2.20']['expires'] === 709 && $byIp['192.0.2.20']['state'] === 'dynamic'
	&& $byIp['198.51.100.9']['mac'] === '00:50:56:c0:00:01', 'ARP states, expiry or MAC normalization are wrong.');
$wan = $arp->read(NeighborFilter::fromInput('arp', ['interface' => 'wan', 'resolve' => 'false'], $roles));
checkNeighbors(array_column($wan['rows'], 'ip') === ['192.0.2.3', '198.51.100.9'] && $wan['total'] === 6 && $wan['counts']['dynamic'] === 3,
	'The role filter must map wan to em0 and keep table-wide counts.');
checkNeighbors($arp->read(NeighborFilter::fromInput('arp', ['interface' => 'em1', 'state' => 'permanent', 'resolve' => 'false'], $roles))['matched'] === 2
	&& $arp->read(NeighborFilter::fromInput('arp', ['state' => 'incomplete', 'resolve' => 'false'], $roles))['rows'][0]['ip'] === '192.0.2.77',
		'Interface and state filters failed.');
$limited = $arp->read(NeighborFilter::fromInput('arp', ['limit' => '2', 'resolve' => 'false'], $roles));
checkNeighbors(count($limited['rows']) === 2 && $limited['matched'] === 6 && $limited['truncated'], 'The row limit must apply after filtering and report truncation.');
checkNeighbors($arp->read(NeighborFilter::fromInput('arp', ['filter' => '00:50:56', 'resolve' => 'false'], $roles))['matched'] === 2
	&& $arp->read(NeighborFilter::fromInput('arp', ['filter' => 'ETHERNET', 'resolve' => 'false'], $roles))['matched'] === 6
	&& $arp->read(NeighborFilter::fromInput('arp', ['filter' => 'em0', 'resolve' => 'false'], $roles))['matched'] === 2,
		'The search must cover MAC, link type and interface, ignoring case.');

// 2. Names: bounded getent calls, deduplicated, link-local skipped, only the displayed rows unless a search needs them.
$lookups = [];
$names = new NeighborNames($recorder($lookups, static fn(array $argv) => match ($argv[6]) {
	'192.0.2.1' => new CommandOutput(0, "192.0.2.1 Gateway.Lab.example. alias\n"),
	'192.0.2.20' => new CommandOutput(0, "192.0.2.999 bad.example\n192.0.2.20 <bad>\n"),
	'2001:db8:1::2' => new CommandOutput(0, "2001:db8:1::2 host-two.lab.example\n"),
	default => new CommandOutput(2, ''),
}));
$resolving = new NeighborTable('arp', $names, new MacVendors(static fn() => null), $facts($tableOf('arp.json')));
$view = $resolving->read(NeighborFilter::fromInput('arp', ['limit' => '2'], $roles));
checkNeighbors($lookups !== [] && count($lookups) === 2 && $view['rows'][0]['host'] === 'gateway.lab.example' && !isset($view['rows'][1]['host']),
	'Only the displayed rows are resolved, and names are lower-cased and validated.');
foreach ($lookups as [$argv, $limit]) {
	checkNeighbors(array_slice($argv, 0, 6) === ['/bin/timeout', '-k', '0.1s', '0.2s', '/usr/bin/getent', 'hosts'] && $limit === 4096, 'A name lookup must be fixed and bounded.');
}
$lookups = [];
$search = $resolving->read(NeighborFilter::fromInput('arp', ['filter' => 'gateway.lab', 'limit' => '1'], $roles));
checkNeighbors($search['matched'] === 1 && $search['rows'][0]['ip'] === '192.0.2.1' && count($lookups) === 6, 'A search resolves every candidate so a hostname can match.');
$lookups = [];
$nd = new NeighborTable('ndp', $names, new MacVendors(static fn() => null), $facts([], $tableOf('ndp.json')));
$six = $nd->read(NeighborFilter::fromInput('ndp', [], $roles));
$resolved = array_column($six['rows'], 'host', 'ip');
checkNeighbors($resolved === ['2001:db8:1::2' => 'host-two.lab.example'] && count($lookups) === 4,
	'Link-local NDP neighbors must not be looked up: ' . json_encode($resolved) . count($lookups));
$flood = [];
for ($n = 1; $n <= NeighborNames::MAX_HOSTS + 6; $n++) {
	$flood[] = ['ip' => '10.1.' . intdiv($n, 200) . '.' . ($n % 200 + 1), 'mac' => '02:00:00:00:00:01', 'interface' => 'em1', 'expires' => 100,
		'permanent' => false, 'incomplete' => false, 'type' => 'ethernet'];
}
$lookups = [];
$crowd = (new NeighborTable('arp', $names, new MacVendors(static fn() => null), $facts($flood)))
	->read(NeighborFilter::fromInput('arp', ['allRows' => 'true'], $roles));
checkNeighbors(count($lookups) === NeighborNames::MAX_HOSTS && $crowd['resolutionLimited'] && count($crowd['rows']) === count($flood),
	'Name lookups stop after the distinct-host limit.');
$failing = new NeighborNames(static fn() => throw new RuntimeException('no resolver'));
checkNeighbors($failing->annotate([['ip' => '192.0.2.1']]) === [[['ip' => '192.0.2.1']], false], 'A resolver failure leaves numeric rows.');

// 3. Vendors come only from the optional prefix list and only for prefixes that are shown.
$vendors = new MacVendors(static fn() => "00505 Short\n005056 VMware, Inc.\n000C29 \"VMware\"\r\nZZZZZZ Bad\n58 9cfc FreeBSD\n589CFC FreeBSD Foundation\n020000 Evil\x07Name\n");
checkNeighbors($vendors->lookup(['00:50:56:f4:ab:f4', '58:9c:fc:10:52:dd', '02:00:00:00:00:50', 'zz:zz:zz:00:00:00', '12:34:56:78:9a:bc'])
	=== ['00:50:56:f4:ab:f4' => 'VMware, Inc.', '58:9c:fc:10:52:dd' => 'FreeBSD Foundation', '02:00:00:00:00:50' => 'EvilName'], 'Vendor lookup is wrong.');
checkNeighbors((new MacVendors(static fn() => null))->lookup(['00:50:56:f4:ab:f4']) === [], 'A missing prefix list must leave vendors empty.');
$withVendor = new NeighborTable('arp', new NeighborNames(static fn() => new CommandOutput(1, '')), $vendors, $facts($tableOf('arp.json')));
checkNeighbors($withVendor->read(NeighborFilter::fromInput('arp', ['filter' => 'vmware', 'resolve' => 'false'], $roles))['matched'] === 3, 'The search covers vendors.');

// 4. NDP: command, projection of every state and the incomplete-or-expired count.
$calls = [];
$ndp = new NeighborTable('ndp', new NeighborNames(static fn() => new CommandOutput(1, '')), new MacVendors(static fn() => null), $facts([], $tableOf('ndp.json')));
$table = $ndp->read(NeighborFilter::fromInput('ndp', ['resolve' => 'false'], $roles));
checkNeighbors($table['total'] === 5 && $table['counts'] === ['dynamic' => 1, 'permanent' => 2, 'incomplete' => 1, 'expired' => 1], 'The NDP counts are wrong.');
$byIp = array_column($table['rows'], null, 'ip');
checkNeighbors($byIp['2001:db8:1::2']['expires'] === 30 && $byIp['2001:db8:1::99']['state'] === 'incomplete' && $byIp['2001:db8:1::99']['mac'] === null
	&& $byIp['2001:db8:2::5']['state'] === 'expired' && $byIp['fe80::5a9c:fcff:fe10:52dd%em1']['state'] === 'permanent', 'NDP states are wrong.');
checkNeighbors(array_column($table['rows'], 'ip') === ['2001:db8:1::1', '2001:db8:1::2', '2001:db8:1::99', '2001:db8:2::5',
	'fe80::5a9c:fcff:fe10:52dd%em1'], 'NDP rows must be ordered by address.');
checkNeighbors($ndp->read(NeighborFilter::fromInput('ndp', ['state' => 'expired', 'resolve' => 'false'], $roles))['matched'] === 1
	&& $ndp->read(NeighborFilter::fromInput('ndp', ['interface' => 'wan', 'resolve' => 'false'], $roles))['matched'] === 1, 'NDP filters failed.');

// 5. Hostile or malformed kernel output is refused, never shown as a table.
$bad = static function (string $kind, array|bool $table) use ($facts): Closure {
	$fake = $facts();
	$fake->fail = $table === true;
	if (is_array($table)) {
		$fake->neighbours = [$kind === 'arp' ? 'inet' : 'inet6' => $table];
	}
	return static fn() => (new NeighborTable($kind, facts: $fake))->read(NeighborFilter::fromInput($kind, ['resolve' => 'false'], []));
};
$arpRow = ['ip' => '192.0.2.1', 'mac' => '00:11:22:33:44:55', 'interface' => 'em0', 'expires' => 10, 'permanent' => false, 'incomplete' => false, 'type' => 'ethernet'];
$ndpRow = ['ip' => '2001:db8::1', 'mac' => '00:11:22:33:44:55', 'interface' => 'em0', 'expires' => 10, 'permanent' => false, 'incomplete' => false,
	'type' => 'ethernet', 'state' => 'R', 'router' => false];
foreach ([
	['arp', ['x' => 1]], ['arp', true], ['arp', ['x']],
	['arp', [['ip' => '<b>'] + $arpRow]],
	['arp', [['ip' => '2001:db8::1'] + $arpRow]],
	['arp', [['ip' => '192.0.2.0/24'] + $arpRow]],
	['arp', [['mac' => 'zz'] + $arpRow]],
	['arp', [['interface' => 'em0/../x'] + $arpRow]],
	['arp', [['expires' => -1] + $arpRow]],
	['arp', [['type' => "eth\nernet"] + $arpRow]],
	['ndp', [['ip' => '192.0.2.1'] + $ndpRow]],
	['ndp', [['ip' => 'fe80::1%bad/zone'] + $ndpRow]],
	['ndp', [['expires' => 'soon'] + $ndpRow]],
	['ndp', [['state' => 'REACHABLE'] + $ndpRow]],
] as [$kind, $table]) {
	$expectRefusal($bad($kind, $table), RuntimeException::class, "$kind table " . substr(json_encode($table), 0, 60));
}
checkNeighbors($bad('arp', [])()['rows'] === [] && $bad('ndp', [])()['total'] === 0, 'An empty table is a valid snapshot.');

// 6. Query validation uses the shared descriptor: unknown and malformed values are refused.
foreach ([['interface' => 'em0/1'], ['state' => 'expired'], ['limit' => '1001'], ['limit' => '02'], ['resolve' => 'yes'], ['allRows' => '1'], ['filter' => "a\nb"],
	['filter' => str_repeat('x', 101)], ['extra' => '1']] as $query) {
	$expectRefusal(static fn() => NeighborFilter::fromInput('arp', $query, []), InvalidArgumentException::class, 'ARP query ' . json_encode($query));
}
checkNeighbors(NeighborFilter::fromInput('ndp', ['state' => 'expired'], [])->state === 'expired' && NeighborFilter::fromInput('arp', ['allRows' => 'true'], [])->limit === 5000
	&& NeighborFilter::fromInput('arp', [], [])->resolve === true && NeighborFilter::fromInput('arp', ['interface' => ''], [])->device === null,
		'Defaults or the expanded limit are wrong.');
foreach (['arp', 'ndp'] as $kind) {
	foreach (NeighborFilter::schema($kind) as $name => $field) {
		checkNeighbors(is_bool($field['required']), "Declare whether $kind.$name is required.");
	}
}

// 7. Sockets: kernel facts per mode, projection, counts and sanitizing.
require __DIR__ . '/FakeSocketFacts.php';
$row = FakeSocketFacts::row(...);
$socketFacts = new FakeSocketFacts();
$socketFacts->sockets = [
	'inet' => [
		$row('root', 'sshd', 1596, 7, 'tcp4', '', 22), $row('root', 'sshd', 2210, 4, 'tcp4', '192.0.2.1', 22, '192.0.2.20', 51822),
		$row('root', 'syslogd', 1366, 7, 'udp4', '', 514), $row('unbound', 'unbound', 801, 5, 'udp4', '127.0.0.1', 53),
		$row('unbound', 'unbound', 801, 6, 'tcp4', '127.0.0.1', 53), $row('www', 'php-fpm', 2501, 10, 'tcp4', '127.0.0.1', 9000, '127.0.0.1', 41222),
		$row('?', '?', 0, 0, 'tcp4', '192.0.2.1', 443, '192.0.2.20', 40000),
	],
	'inet6' => [$row('root', 'sshd', 1596, 6, 'tcp6', '', 22), $row('root', 'syslogd', 1366, 6, 'udp6', '', 514)],
];
$sockets = new SocketTable($socketFacts);
$every = $sockets->read(SocketFilter::fromInput(['showAll' => 'true']));
$listening = $sockets->read(SocketFilter::fromInput([]));
$ipv6 = $sockets->read(SocketFilter::fromInput(['family' => 'ipv6']));
$ipv6All = $sockets->read(SocketFilter::fromInput(['family' => 'ipv6', 'showAll' => 'true']));
checkNeighbors($socketFacts->asked === ['inet', 'inet', 'inet6', 'inet6'], 'Each socket mode asks the kernel for exactly one family.');
checkNeighbors($every['total'] === 7 && $listening['total'] === 4 && $every['counts'] === ['tcp' => 5, 'udp' => 2]
	&& $every['protocols'] === ['tcp4', 'udp4'] && $every['family'] === 'ipv4' && $every['showAll'] === true
	&& $ipv6['total'] === 2 && $ipv6['family'] === 'ipv6' && $ipv6['counts'] === ['tcp' => 1, 'udp' => 1] && $ipv6All['total'] === 2, 'The socket counts or protocols are wrong.');
checkNeighbors($every['rows'][1] === ['user' => 'root', 'command' => 'sshd', 'pid' => '2210', 'fd' => '4', 'proto' => 'tcp4',
	'local' => '192.0.2.1:22', 'foreign' => '192.0.2.20:51822', 'extra' => '']
	&& $every['rows'][0]['local'] === '*:22' && $every['rows'][0]['foreign'] === '*:*' && $every['rows'][6]['command'] === '?', 'A socket row was misread.');
checkNeighbors($sockets->read(SocketFilter::fromInput(['protocol' => 'UDP4', 'showAll' => 'true']))['matched'] === 2
	&& $sockets->read(SocketFilter::fromInput(['filter' => 'unbound', 'showAll' => 'true']))['matched'] === 2
	&& $sockets->read(SocketFilter::fromInput(['filter' => ':22', 'showAll' => 'true']))['matched'] === 2
	&& $sockets->read(SocketFilter::fromInput(['limit' => '3', 'showAll' => 'true']))['truncated'], 'Socket protocol, search and limit filters failed.');
foreach ([['family' => 'ipv5'], ['showAll' => '1'], ['protocol' => 'tcp/4'], ['limit' => '0'], ['interface' => 'em0'], ['resolve' => 'true']] as $query) {
	$expectRefusal(static fn() => SocketFilter::fromInput($query), InvalidArgumentException::class, 'Socket query ' . json_encode($query));
}
$hostile = (new SocketTable(new class implements FreeSense\System\Native\NetworkFacts {
	public function sockets(string $family): array { return [FakeSocketFacts::row('root', '<script>alert(1)</script>', 1, 2, 'tcp4', '', 1),
		FakeSocketFacts::row('root', "\xff\x01bin", 1, 2, 'tcp4', str_repeat('a', 500), 1)]; }
	public function routes(string $family, ?int $fib = null): array { return []; }
	public function neighbours(string $family): array { return []; }
	public function bpf(): array { return []; }
	public function wlanStations(string $device): array { return []; }
}))->read(SocketFilter::fromInput([]))['rows'];
checkNeighbors($hostile[0]['command'] === '<script>alert(1)</script>', 'Socket text stays literal for the page to escape.');
checkNeighbors($hostile[1]['command'] === '??bin' && strlen($hostile[1]['local']) === 128, 'Socket text must be cleaned and bounded.');
$socketFacts->fail = true;
$expectRefusal(static fn() => $sockets->read(SocketFilter::fromInput([])), RuntimeException::class, 'A failed socket query');

// 8. Delete and clear actions: authorize under the lock before any process, fixed vectors, strict addresses.
$directory = sys_get_temp_dir() . '/fs-neighbors-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
try {
	$store = new ConfigurationStore($directory);
	$store->save('<freesense format="2.0"><system/></freesense>');
	$ran = [];
	$deleted = static fn(array $argv) => new CommandOutput(0, ($argv[2] ?? '') . " (" . ($argv[2] ?? '') . ") deleted\n");
	$commands = NeighborCommand::all($recorder($ran, $deleted), $facts());
	checkNeighbors(array_keys($commands) === ['deleteArpEntry', 'clearArpTable', 'deleteNdpEntry', 'clearNdpTable'], 'The four operations are not registered.');
	$allow = static fn(DOMDocument $doc): bool => true;
	$answer = static fn(string $id, array $values = []) => $commands[$id]->execute($store, $values, $allow);
	checkNeighbors($answer('deleteArpEntry', ['ip' => '192.0.2.20']) === ['message' => 'The ARP entry for 192.0.2.20 was deleted.']
		&& $answer('deleteNdpEntry', ['ip' => 'fe80::5a9c:fcff:fe10:52dd%em1']) === ['message' => 'The NDP entry for fe80::5a9c:fcff:fe10:52dd%em1 was deleted.']
		&& $answer('deleteNdpEntry', ['ip' => '2001:db8:1::2'])['message'] === 'The NDP entry for 2001:db8:1::2 was deleted.', 'A delete receipt is wrong.');
	$clearArp = $commands['clearArpTable']->execute($store, [], $allow);
	$clearNdp = $commands['clearNdpTable']->execute($store, [], $allow);
	checkNeighbors($clearArp === ['message' => 'The ARP table was cleared.'] && $clearNdp === ['message' => 'The NDP table was cleared.'], 'A clear receipt is wrong.');
	checkNeighbors(array_column($ran, 0) === [['/usr/sbin/arp', '-d', '192.0.2.20'], ['/usr/sbin/ndp', '-d', 'fe80::5a9c:fcff:fe10:52dd%em1'],
		['/usr/sbin/ndp', '-d', '2001:db8:1::2'],
		['/usr/sbin/arp', '-d', '-a'], ['/usr/sbin/ndp', '-c']], 'The write commands are not the fixed vectors.');

	$ran = [];
	foreach ([['deleteArpEntry', '2001:db8::1'], ['deleteArpEntry', '-a'], ['deleteArpEntry', '192.0.2.1 -a'], ['deleteArpEntry', '192.0.2.0/24'], ['deleteArpEntry', "192.0.2.1\n"],
		['deleteArpEntry', '192.0.2.256'], ['deleteArpEntry', 'all'], ['deleteNdpEntry', '192.0.2.1'], ['deleteNdpEntry', '-a'], ['deleteNdpEntry', 'fe80::1%em0 -a'],
		['deleteNdpEntry', 'fe80::1%../em0'], ['deleteNdpEntry', 'fe80::1%'], ['deleteNdpEntry', '2001:db8::/64'], ['deleteNdpEntry', 'host.example']] as [$id, $value]) {
		try {
			$answer($id, ['ip' => $value]);
			throw new RuntimeException("$id accepted " . json_encode($value));
		} catch (FormError $error) {
			checkNeighbors($error->status === 422 && isset($error->fields['ip']), "$id must report $value on the ip field.");
		}
	}
	checkNeighbors($ran === [], 'A rejected address reached a process.');

	$withdrawn = static function (DOMDocument $doc): void {
		throw new FormError(403, 'forbidden', 'Access changed. Sign in again.');
	};
	foreach ($commands as $id => $command) {
		try {
			$command->execute($store, str_starts_with($id, 'delete') ? ['ip' => $id === 'deleteArpEntry' ? '192.0.2.1' : '2001:db8::1'] : [], $withdrawn);
			throw new RuntimeException("$id ran after the grant was withdrawn.");
		} catch (FormError $error) {
			checkNeighbors($error->status === 403, 'A withdrawn grant must answer 403.');
		}
	}
	checkNeighbors($ran === [], 'A process ran before the grant was rechecked.');

	$missing = NeighborCommand::all(static fn(array $argv) => new CommandOutput(1, ''), $facts());
	try {
		$missing['deleteArpEntry']->execute($store, ['ip' => '192.0.2.77'], $allow);
		throw new RuntimeException('A missing entry was reported as deleted.');
	} catch (FormError $error) {
		checkNeighbors($error->status === 404 && $error->reason === 'neighbor_not_found', 'A missing entry must answer 404.');
	}
	// An entry that is still in the table when the tool fails is a failure, not a missing entry.
	$stuck = NeighborCommand::all(static fn(array $argv) => new CommandOutput(1, ''), $facts($tableOf('arp.json'), $tableOf('ndp.json')));
	foreach ([['deleteArpEntry', '192.0.2.20'], ['deleteNdpEntry', '2001:db8:1::2']] as [$id, $ip]) {
		try {
			$stuck[$id]->execute($store, ['ip' => $ip], $allow);
			throw new RuntimeException('A failed delete of a present entry succeeded.');
		} catch (FormError $error) {
			checkNeighbors($error->status === 503 && $error->reason === 'neighbor_unavailable', 'A present entry that could not be deleted must answer 503.');
		}
	}
	$down = $facts();
	$down->fail = true;
	foreach ([static fn() => new CommandOutput(1, 'deleted'), static fn() => throw new RuntimeException('exec /usr/sbin/arp failed at /dev/secret')] as $failure) {
		foreach (NeighborCommand::all($failure, $down) as $id => $command) {
			try {
				$command->execute($store, str_starts_with($id, 'delete') ? ['ip' => $id === 'deleteArpEntry' ? '192.0.2.1' : '2001:db8::1'] : [], $allow);
				throw new RuntimeException("$id hid a native failure.");
			} catch (FormError $error) {
				checkNeighbors($error->status === 503 && !str_contains($error->getMessage(), 'secret') && !str_contains($error->getMessage(), 'exec'), "$id leaked a native failure.");
			}
		}
	}
} finally {
	array_map('unlink', glob("$directory/*") ?: []);
	@rmdir($directory);
}
echo "Neighbor diagnostics: ARP, NDP and socket projections, filters, names, vendors and write actions verified.\n";
