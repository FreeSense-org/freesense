<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Interfaces\LanAddress;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Interfaces\WanAddress;
use FreeSense\System\CommandOutput;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';
require __DIR__.'/FakeNetworkFacts.php';

function wanCheck(bool $ok, string $message): void {
	if (!$ok) { throw new LogicException($message); }
}
function wanRefuses(Closure $operation): void {
	try { $operation(); } catch (InvalidArgumentException|RuntimeException) { return; }
	throw new LogicException('An unsafe WAN operation succeeded.');
}
$directory = sys_get_temp_dir() . '/freesense-wan-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
try {
	$store = new ConfigurationStore($directory);
	$store->initialize();
	$base = '<freesense format="2.0"><system><hostname>edge</hostname></system><interfaces>'
		. '<lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces></freesense>';
	$store->save($base);
	$head = "lo0: flags=8049<UP,LOOPBACK> mtu 16384\n\tinet 127.0.0.1/8\n"
		. "em0: flags=8843<UP,RUNNING> mtu 1500\n\tinet 192.0.2.1/24\nem1: flags=8843<UP,RUNNING> mtu 1500\n";
	$snapshot = $head;
	$collector = IfconfigFixture::collector(static function () use (&$snapshot): string { return $snapshot; });
	$dhcp = false;
	$routes = [];
	$mutations = [];
	$readFailure = false;
	$removeRoute = false;
	$link = 'em1';
	$withRoute = static fn(string $ip, string $device): array => ['destination' => '0.0.0.0', 'prefix' => 0, 'gateway' => $ip,
		'interface' => $device, 'flags' => ['U', 'G', 'S'], 'mtu' => 0, 'weight' => 1, 'expire' => 0];
	$net = new FakeNetworkFacts();
	$net->routeResolver = static function (string $family, ?int $fib) use (&$routes, &$readFailure, &$link): array {
		if ($readFailure) { throw new RuntimeException('The system query was refused or failed.'); }
		// Every gateway is reachable directly through $link, as the kernel's route lookup answered before.
		$direct = static fn(string $destination): array => ['destination' => $destination, 'prefix' => 1, 'gateway' => 'link#1', 'flags' => ['U'],
			'interface' => $link, 'mtu' => 0, 'weight' => 1, 'expire' => 0];
		return [...$routes, $direct('0.0.0.0'), $direct('128.0.0.0')];
	};
	$command = static function (array $args) use (&$dhcp, &$routes, &$mutations, &$readFailure, &$removeRoute,
		&$snapshot, &$link, $head, $withRoute): CommandOutput {
		if ($args[0] === '/usr/sbin/service') {
			return new CommandOutput($dhcp ? 0 : 1, '');
		}
		$mutations[] = $args;
		if ($args[0] === '/sbin/ifconfig' && $args[2] === 'inet') {
			$snapshot = $head . "\tinet {$args[3]}\n";
		}
		if ($args[0] === '/sbin/route' && $args[2] === 'add' && !$removeRoute) {
			$routes = [$withRoute($args[5], $args[7])];
		}
		if ($args[0] === '/sbin/dhclient') { $dhcp = true; }
		return new CommandOutput(0, '');
	};
	$wan = new WanAddress($store, $collector, $command, $net);
	$ready = static fn() => WanAddress::assertReady($store->document(), $collector->collect()->devices, $command, static fn() => null, $net);
	wanCheck($wan->apply() === null, 'Unselected WAN performs no native work.');
	$ready();
	foreach ([['em1', 'DHCP', '198.51.100.1'], ['em1','198.51.100.2/24', null], ['em1','198.51.100.2/24','203.0.113.1'],
		['em1','198.51.100.2/24','198.51.100.2'], ['em1','198.51.100.2/24','198.51.100.255'], ['em1','198.51.100.2/24','198.51.100.0'],
		['em1','198.51.100.2/32','198.51.100.3'], ['em1','192.0.2.128/25','192.0.2.130'], ['em1','192.0.2.8/25','192.0.2.9'],
		['em0','dhcp',null], ['em5','dhcp',null], ['lo0','dhcp',null], ['inet6','dhcp',null], ['em1','v6',null]] as $bad) {
		wanRefuses(fn() => $wan->save(...$bad));
		wanCheck($store->read() === $base, 'Invalid save changed the configuration.');
	}
	wanCheck($mutations === [], 'Saving an endpoint never changes a live interface.');
	$wan->save('em1', '198.51.100.2/31', '198.51.100.3');
	$wan->save('em1', '198.51.100.2/29', '198.51.100.1');
	$xml = $store->read();
	wanCheck(str_contains($xml, '<hostname>edge</hostname>') && str_contains($xml, '<upstream4>198.51.100.1</upstream4>'), 'Fresh selection kept unrelated configuration.');
	wanRefuses(fn() => (new LanAddress($store, $collector, $command))->save('198.51.100.4/29'));
	wanRefuses(fn() => $wan->save('em5', 'dhcp'));
	wanCheck($store->read() === $xml, 'Failed edits left the committed WAN selection intact.');
	// As 1.2, another interface may use DHCP beside a static WAN.
	(new LanAddress($store, $collector, $command))->save('DHCP');
	wanCheck(str_contains($store->read(), '<ipaddr>dhcp</ipaddr>'), 'A DHCP LAN beside a static WAN was refused.');
	$store->save($xml);
	foreach (['<upstream4>198.51.100.1</upstream4><upstream4>198.51.100.1</upstream4>', '<upstream4>dhcp</upstream4>',
		'<upstream4>198.51.100.1</upstream4><disabled/>', '<upstream4>198.51.100.1</upstream4><gateway>other</gateway>'] as $field) {
		$store->save(str_replace('<upstream4>198.51.100.1</upstream4>', $field, $xml));
		wanRefuses($wan->apply(...)); wanRefuses($ready);
	}
	$store->save($xml);
	$readFailure = true;
	wanRefuses($wan->apply(...)); wanRefuses($ready);
	$readFailure = false;
	foreach ([[$withRoute('198.51.100.3', 'em1')], [$withRoute('198.51.100.1', 'em0')], [[], []],
		[$withRoute('198.51.100.1','em1'), $withRoute('198.51.100.4','em1')]] as $foreign) {
		$routes = $foreign;
		wanRefuses($wan->apply(...)); wanRefuses($ready);
		wanCheck($routes === $foreign && $mutations === [], 'Conflicting or ambiguous routing state was modified.');
	}
	$routes = [];
	$removeRoute = true;
	wanRefuses($wan->apply(...)); wanRefuses($ready);
	$removeRoute = false;
	$link = 'em0'; wanRefuses($wan->apply(...));
	$link = 'em1'; $wan->apply(); $ready();
	$count = count($mutations);
	wanCheck($wan->apply() === 'WAN IPv4 address and default route applied.' && count($mutations) === $count, 'Confirmed static selection was not idempotent.');
	$wan->save('em1', 'DHCP');
	wanCheck(!str_contains($store->read(), '<subnet>29</subnet>'), 'DHCP retained a stale static prefix.');
	wanRefuses($wan->apply(...)); wanRefuses($ready);
	$routes = []; $snapshot = $head;
	wanCheck(str_contains($wan->apply(), 'waiting') && $dhcp, 'A pending request was mistaken for a lease.');
	wanRefuses($ready);
	$snapshot .= "\tinet 198.51.100.2/29\n";
	wanCheck(str_contains($wan->apply(), 'waiting'), 'An address alone was mistaken for a usable lease.');
	$routes = [$withRoute('203.0.113.1', 'em1')];
	wanRefuses($wan->apply(...)); wanRefuses($ready);
	$routes = [$withRoute('198.51.100.1', 'em1')];
	wanCheck($wan->apply() === 'WAN DHCP IPv4 address and default route observed.', 'Actual WAN lease and route were not recognized.');
	$ready();
	$link = 'em0';
	wanRefuses($ready);
	$link = 'em1';
	$dhcp = false; wanRefuses($ready);
} finally {
	foreach (['config.xml','config.lock','config-history.json'] as $file) {
		if (is_file("$directory/$file")) { unlink("$directory/$file"); }
	}
	rmdir($directory);
}
echo "WAN assignment, DHCP and static uplinks, route ownership, retries and forwarding readiness passed.\n";
