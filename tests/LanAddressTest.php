<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Interfaces\LanAddress;
use FreeSense\Network\Interfaces\LanAssignment;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\System\CommandOutput;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';

function checkLan(bool $ok, string $reason): void {
	if (!$ok) {
		throw new RuntimeException($reason);
	}
}
function refuseLan(Closure $fn): void {
	try {
		$fn();
	} catch (InvalidArgumentException|RuntimeException) {
		return;
	}
	throw new LogicException('Expected LAN operation to be refused.');
}

$dir = sys_get_temp_dir() . '/freesense-lan-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->initialize();
	$head = "lo0: flags=8049<UP,LOOPBACK,RUNNING> mtu 16384\nem0: flags=8843<UP,RUNNING> mtu 1500\n";
	$snapshot = $head;
	$collector = IfconfigFixture::collector(static function () use (&$snapshot): string { return $snapshot; });
	$calls = [];
	$client = false;
	$failure = false;
	$command = static function (array $argv) use (&$calls, &$client, &$snapshot, $head, &$failure): CommandOutput {
		$calls[] = $argv;
		if ($argv[0] === '/usr/sbin/service') {
			return new CommandOutput($client ? 0 : 1, '');
		}
		if ($failure) {
			return new CommandOutput(1, '');
		}
		if ($argv[0] === '/sbin/ifconfig' && ($argv[2] ?? '') === 'inet') {
			$snapshot = $head . "\tinet " . $argv[3] . "\n";
		} elseif ($argv[0] === '/sbin/dhclient') {
			$client = true;
		}
		return new CommandOutput(0, '');
	};
	$policy = new LanAddress($store, $collector, $command);
	checkLan($policy->apply() === null && $calls === [], 'Unconfigured startup performs no network queries or changes.');
	refuseLan(fn() => $policy->save('DHCP'));
	$wrap = static fn(string $children): string => '<freesense format="2.0"><system><hostname>lab</hostname></system>'
		. '<interfaces>' . $children . '</interfaces></freesense>';
	foreach (['<lan><if>lo0</if><enable/></lan>', '<lan><if>missing0</if><enable/></lan>', '<lan><if>em0</if></lan>',
		'<wan><device>em0</device></wan><lan><enable/><if>em0</if></lan>',
		'<lan><if>em0</if><enable/><ipaddr>dhcp</ipaddr><ipaddr>dhcp</ipaddr></lan>'] as $invalid) {
		$store->save($wrap($invalid));
		refuseLan(fn() => $policy->save('DHCP'));
		checkLan($store->read() === $wrap($invalid), 'Invalid assignment left untouched.');
	}
	// Both existing configuration editors compare competing device names byte-for-byte.
	$other = '<wan><device> em0 </device></wan>';
	$assignment = LanAssignment::present('em0', $collector);
	checkLan($assignment !== null, 'Physical LAN fixture is present.');
	$store->save($assignment->apply($wrap($other)));
	$policy->save('DHCP');
	checkLan(str_contains($store->read(), $other), 'Assignment edits preserve a padded competing value.');
	$store->save($wrap('<lan><if>em0</if><enable/><descr>local</descr></lan>'));
	$before = $store->read();
	foreach (['', '127.0.0.1/8', '0.1.2.3/16', '224.1.2.3/24', '192.0.2.0/24', '192.0.2.255/24',
		'192.0.2.1/0', '192.0.2.1/01', '192.0.2.1', '192.0.2.1/33', "DHCP\nanything", '2001:db8::1/64'] as $bad) {
		refuseLan(fn() => $policy->save($bad));
		checkLan($before === $store->read(), 'Rejected input does not modify configuration.');
	}
	foreach (['192.0.2.0/31', '192.0.2.255/32', '192.0.2.1/24'] as $cidr) {
		checkLan(str_contains($policy->save($cidr), 'next startup'), 'Save tells operator when change takes effect.');
	}
	checkLan($calls === [] && str_contains($store->read(), '<hostname>lab</hostname>'), 'Save uses no mutating commands.');
	$stages = [];
	$stage = static function (string $message) use (&$stages): void { $stages[] = $message; };
	checkLan($policy->apply($stage) === 'LAN IPv4 address applied.' && $stages === ['Applying LAN address.'], 'Static configuration confirmed.');
	$count = count($calls);
	$policy->apply();
	checkLan(count($calls) === $count + 1, 'Repeated static application does not issue another ifconfig command.');
	$policy->save('dhCp');
	checkLan(!str_contains($store->read(), '<subnet>'), 'Switch to DHCP removes obsolete prefix.');
	refuseLan($policy->apply(...));
	$snapshot = $head;
	$failure = true;
	refuseLan($policy->apply(...));
	$failure = false;
	checkLan($policy->apply($stage) === 'LAN DHCP client started; waiting for an IPv4 address.'
		&& end($stages) === 'Requesting LAN DHCP lease.', 'An outstanding DHCP request is not a lease.');
	checkLan(in_array(['/sbin/dhclient', '-b', 'em0'], $calls, true), 'Starts the background base DHCP client.');
	$snapshot .= "\tinet 192.0.2.2/24\n";
	$count = count($calls);
	checkLan($policy->apply() === 'LAN DHCP client running; IPv4 address observed.'
		&& count($calls) === $count + 1, 'Running client observed without restarting it.');
} finally {
	foreach (['config.xml', 'config.lock', 'config-history.json'] as $file) {
		if (is_file("$dir/$file")) {
			unlink("$dir/$file");
		}
	}
	rmdir($dir);
}
echo "LAN IPv4 policy, observation and startup application checks passed.\n";
