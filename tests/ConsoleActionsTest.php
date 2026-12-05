<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Console\ConsoleActions;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\CommandOutput;
use FreeSense\System\Native\SystemInfo;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/FakePfFacts.php';
require_once __DIR__ . '/PfTextFixture.php';

function checkAction(bool $condition, string $reason): void {
	if (!$condition) {
		throw new RuntimeException($reason);
	}
}

$log = tempnam(sys_get_temp_dir(), 'freesense-filter-');
$commands = [];
$available = true;
$failAt = '';
$command = static function (array $argv) use (&$commands, &$failAt): CommandOutput {
	$commands[] = $argv;
	return new CommandOutput(end($argv) === $failAt ? 1 : 0, "fixture result\x1b[2J\n");
};
$exists = static function (string $path) use (&$available): bool {
	return $available && in_array($path, [SystemInfo::HELPER, '/usr/local/etc/rc.d/nginx', '/usr/local/etc/rc.d/php_fpm'], true);
};
$dir = sys_get_temp_dir() . '/freesense-actions-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
$store = new ConfigurationStore($dir);
$store->initialize();
$queries = [];
$readStates = static function (array $query) use (&$queries): array {
	$queries[] = $query;
	return ['total' => 79, 'truncated' => true, 'rows' => [['interface' => 'all', 'protocol' => 'tcp',
		'source' => '203.0.113.2:12345', 'destination' => '192.0.2.2:443', 'original_source' => null,
		'original_destination' => '198.51.100.1:8443', 'state' => 'ESTABLISHED:ESTABLISHED',
		'packets_in' => '4', 'packets_out' => '5', 'bytes_in' => '240', 'bytes_out' => '300']]];
};
$pfFacts = new FakePfFacts();
$pfFacts->status =
	PfTextFixture::status(
	"Status: Enabled for 0 days 00:10:00          Debug: Urgent\n\nState Table                          Total             Rate\n  current entries                        7               \n  searches                            1200           2.0/s\n",
	time());
$actions = new ConsoleActions($command, $exists, static fn(): string => 'Fleet seed pending: attended', $log, $store, $readStates, null, $pfFacts);
try {
	foreach ([5, 6, 11, 16] as $number) {
		checkAction($actions->prompt($number) !== null, 'mutations need explicit operator input');
		$actions->run($number, 'yes');
	}
	foreach (['-c 200', "127.0.0.1\n", 'example.invalid', '127.0.0.1; command'] as $invalid) {
		$actions->run(7, $invalid);
	}
	foreach ([3, 4, 12, 13, 15] as $number) {
		checkAction($actions->run($number) !== '', 'unavailable capability has specific feedback');
	}
	checkAction($commands === [], 'wrong confirmations and invalid input must never launch commands');
	checkAction(!$actions->available(15) && $actions->prompt(15) === null, 'fresh store has no previous configurations');
	$old = $store->read();
	$next = '<freesense format="2.0"><interfaces/><label>private-config-value</label></freesense>';
	$store->save($next);
	$id = array_key_first($store->recentBackups());
	checkAction($actions->available(15) && str_contains($actions->prompt(15), $id)
		&& !str_contains($actions->prompt(15), 'private-config-value'), 'display only backup metadata');
	$actions->run(15, $id);
	$actions->run(15, 'RESTORE cfg-0000000000000000');
	checkAction($store->read() === $next, 'wrong or stale restore confirmation does not change config');
	$actions->run(15, "RESTORE $id");
	checkAction($store->read() === $old, 'restore selects exact private snapshot');
	checkAction($actions->run(17) === 'Fleet seed pending: attended' && $commands === [], 'Fleet summary is local');
	$actions->run(5, 'REBOOT');
	$actions->run(6, 'POWER OFF');
	checkAction($commands === [['/sbin/shutdown', '-r', 'now'], ['/sbin/shutdown', '-p', 'now']], 'exact power commands');
	$commands = [];
	foreach (['192.0.2.4' => '-4', '2001:db8::1' => '-6'] as $address => $family) {
		$output = $actions->run(7, $address);
		checkAction(end($commands) === ['/usr/bin/timeout', '-k', '1', '6', '/sbin/ping', $family, '-n', '-c', '3', $address], 'bounded numeric ping');
		checkAction(!str_contains($output, "\x1b"), 'terminal control removed');
	}
	$commands = [];
	$available = false;
	$actions->run(9);
	$actions->run(11, 'RESTART GUI');
	checkAction($commands === [], 'absent utilities and services stay unavailable');
	$available = true;
	$states = $actions->run(9, '8443');
	checkAction($queries === [['limit' => 12, 'filter' => '8443']] && str_contains($states, '192.0.2.2:443')
		&& str_contains($states, '198.51.100.1:8443') && str_contains($states, 'Bytes in/out 240/300')
		&& str_contains($states, 'Partial result'), 'Filtered NAT states');
	$commands = [];
	$info = $actions->run(9, 'INFO');
	checkAction($commands === [] && $pfFacts->asked === ['pfStatus'] && preg_match('/\AStatus: Enabled for 0 days 00:1[01]:[0-9]{2}\n/', $info) === 1
		&& str_contains($info, 'current entries') && str_contains($info, '2.0/s') &&!str_contains($info, "\x1b"), 'PF summary from the typed status: ' . $info);
	$pfFacts->fail = true;
	checkAction($actions->run(9, 'INFO') === 'PF statistics are unavailable on this appliance.', 'A failed PF status read is unavailable');
	$pfFacts->fail = false;
	$failAt = 'status';
	$actions->run(11, 'RESTART GUI');
	checkAction(end($commands) === ['/usr/bin/timeout', '-f', '-k', '2', '30', '/usr/sbin/service', 'nginx', 'status'], 'stopped service stays stopped');
	$failAt = '';
	$actions->run(16, 'RESTART PHP-FPM');
	checkAction(end($commands) === ['/usr/bin/timeout', '-f', '-k', '2', '30', '/usr/sbin/service', 'php_fpm', 'restart'], 'explicit active service restart');
	$switched = [];
	$shell = new ConsoleActions($command, $exists, store: $store, secureShell: static function (bool $enable) use (&$switched): string {
		$switched[] = $enable;
		return 'switched';
	});
	checkAction($shell->available(14) && str_contains((string)$shell->prompt(14), 'ENABLE SSH'), 'a stored disabled shell offers enable');
	checkAction($shell->run(14, 'DISABLE SSH') !== 'switched' && $shell->run(14, '') !== 'switched' && $switched === [], 'only the offered confirmation acts');
	checkAction($shell->run(14, 'ENABLE SSH') === 'switched' && $switched === [true], 'confirmed enable');
	$commands = [];
	checkAction($actions->run(5, 'REROOT') === 'Reroot requested.' && $actions->run(5, 'SINGLE USER') === 'Reboot requested.'
		&& $commands === [['/sbin/reboot', '-r'], ['/sbin/nextboot', '-o', '-s', '-k', 'kernel'], ['/sbin/shutdown', '-r', 'now']], 'pinned reboot choices');
	checkAction(str_contains($actions->run(10), 'No recent firewall decisions'), 'empty current firewall log');
	$prefix = 'Oct 14 13:12:32 fw filterlog[81]: ';
	$record = '5,,,4100012345,vtnet0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,198.51.100.7,203.0.113.2,51234,22,0,S,123456,,64240,,mss';
	file_put_contents($log, str_repeat($prefix . $record . "\n", 14) . "unparsed\x1b[2J\n");
	$output = $actions->run(10);
	checkAction(substr_count($output, '198.51.100.7:51234') === 12 && str_contains($output, '203.0.113.2:22')
		&& str_contains($output, 'rule 5') && str_contains($output, 'Partial result'), 'newest twelve structured decisions');
	checkAction(str_contains($output, 'Malformed records skipped: 1')
		&& !str_contains($output, 'unparsed') && !str_contains($output, "\x1b"), 'malformed private text never reaches the terminal');
	file_put_contents($log, $prefix . str_replace('51234,22', '51235,443', $record) . "\n");
	$output = $actions->run(10);
	checkAction(str_contains($output, '203.0.113.2:443') && !str_contains($output, '51234'), 'refresh reopens the current log');
} finally {
	unlink($log);
	foreach (['config.xml', 'config.lock', 'config-history.json', 'config-revision.json'] as $name) {
		if (file_exists("$dir/$name")) {
			unlink("$dir/$name");
		}
	}
	rmdir($dir);
}
echo "Physical console action checks passed.\n";

