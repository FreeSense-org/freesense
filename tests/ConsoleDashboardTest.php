<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Console\ConsoleDashboard;
use FreeSense\Console\ConsoleOverview;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Diagnostics\SnapshotCollector;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';
require __DIR__.'/FakeNetworkFacts.php';
require_once __DIR__ . '/FakeSystemFacts.php';

function dashboardExpect(bool $condition): void {
	if (!$condition) {
		throw new RuntimeException('Unexpected overview, menu layout or terminal escaping.');
	}
}

$dir = rtrim(sys_get_temp_dir(), '/') . '/fs-overview-' . bin2hex(random_bytes(5));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><interfaces><lan><if>em0</if><enable/></lan>'
		. '<wan><if>em2</if><enable/></wan></interfaces></freesense>');
	$net = IfconfigFixture::collector(static fn(array $args): string => "em0: flags=1<UP> mtu 1500\n"
		. "\tinet 192.0.2.1/24\n\tinet6 2001:db8::c/64\n\tstatus: active\n"
		. "lo0: flags=8049<UP,LOOPBACK> mtu 16384\n");
	$routes = new FakeNetworkFacts();
	$routes->routes['inet'] = [['destination' => '0.0.0.0', 'prefix' => 0, 'gateway' => '192.0.2.254', 'flags' => ['U', 'G'], 'interface' => 'em0',
		'mtu' => 0, 'weight' => 1, 'expire' => 0]];
	$boot = time() - (3 * 86400 + 4 * 3600 + 5 * 60);
	$facts = new FakeSystemFacts(['machdep.bootmethod' => 'UEFI']);
	$facts->boot = $boot;
	$overview = new ConsoleOverview($store, $net, static fn(): ?string => null, 'amd64', facts: $facts, routes: $routes);
	dashboardExpect($overview->firmware === 'UEFI');
	dashboardExpect(str_contains(json_encode($overview->snapshot()), '3d 4h 5m'));
	foreach (['BIOS' => 'BIOS', 'weird' => 'unknown'] as $method => $expected) {
		dashboardExpect((new ConsoleOverview($store, $net, static fn(): ?string => null, 'amd64',
			facts: new FakeSystemFacts(['machdep.bootmethod' => $method]), routes: $routes))->firmware === $expected);
	}
	// A missing boot method sysctl is unknown, and an unreadable boot time leaves the uptime unknown.
	$bare = new ConsoleOverview($store, $net, static fn(): ?string => null, 'amd64', facts: new FakeSystemFacts(), routes: $routes);
	dashboardExpect($bare->firmware === 'unknown');
	foreach (['2.70' => 'UEFI', 'platform text' => 'unknown', '' => 'unknown'] as $version => $expected) {
		$armFacts = new FakeSystemFacts();
		if ($version !== '') {
			$armFacts->kenv['efi-version'] = $version;
		}
		$arm = new ConsoleOverview($store, $net, static fn(): ?string => null, 'arm64', facts: $armFacts, routes: $routes);
		dashboardExpect($arm->firmware === $expected && $arm->snapshot()['firmware'] === $expected);
	}
	$snapshot = $overview->snapshot();
	$board = new ConsoleDashboard();
	$home = $board->home($snapshot, 80, 24);
	dashboardExpect(str_contains($home, '192.0.2.254') && str_contains($home, '192.0.2.1/24')
		&& str_contains($home, '2001:db8::c/64') && str_contains($home, 'missing') && !str_contains($home, 'lo0'));
	foreach (ConsoleDashboard::OPTIONS as $label) {
		dashboardExpect(str_contains($home, $label));
	}
	dashboardExpect(substr_count($home, "\n") < 24 && !str_contains($home, 'Fleet seed'));
	// A long host name is shortened; the state after it (here the administrator password) is never cut at 80 columns.
	$long = $snapshot + ['administrator' => 'set'];
	$long['administrator'] = 'set';
	$long['hostname'] = str_repeat('very-long-firewall-name-', 4) . 'example.test';
	$wide = $board->home($long, 80, 24);
	dashboardExpect(str_contains($wide, 'Admin password set') && str_contains($wide, 'very-long-firewall') && str_contains($wide, '...'));
	$snapshot['fleet'] = 'Fleet seed pending: attended';
	$snapshot['hostname'] = "bad\033]0;title\007";
	dashboardExpect(str_contains($board->home($snapshot, 80, 24), $snapshot['fleet'])
		&& !str_contains($board->home($snapshot, 80, 24), "\033]"));
	foreach ([0 => 'Logout', 1 => 'Maintenance shell', 2 => 'Fleet management'] as $page => $option) {
		dashboardExpect(str_contains($board->home($snapshot, 40, 24, $page), $option));
	}
	dashboardExpect(str_contains($board->network($snapshot), 'MTU 1500'));
} finally {
	foreach (['config.xml', 'config.lock'] as $file) {
		if (is_file($dir . '/' . $file)) {
			unlink($dir . '/' . $file);
		}
	}
	rmdir($dir);
}
echo "Appliance overview, network and Fleet status, all menu numbers and narrow layout passed.\n";
