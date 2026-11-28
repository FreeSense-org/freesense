<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Console\BootProgress;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function expectBoot(bool $ok): void {
	if (!$ok) {
		throw new RuntimeException('Unexpected boot progress, layout or diagnostic state.');
	}
}

$boot = new BootProgress();
expectBoot(!$boot->observe('da0: unrelated device details'));
expectBoot($boot->observe('Mounting local filesystems:.'));
expectBoot($boot->observe('Starting Network: lo0.'));
expectBoot(!str_contains($boot->summary(), 'DHCP'));
expectBoot($boot->observe('DHCPDISCOVER on em0 to 255.255.255.255'));
expectBoot($boot->observe('bound to 192.0.2.4 -- renewal in 7200 seconds.'));
expectBoot(!str_contains($boot->summary(), '192.0.2.'));
expectBoot($boot->observe('Enabling pf.'));
expectBoot($boot->observe('FreeSense configuration ready.'));
expectBoot($boot->observe('Requesting WAN DHCP lease.'));
expectBoot($boot->observe('WAN DHCP client started. Still waiting for an IPv4 address and default route.'));
expectBoot($boot->observe('WAN DHCP IPv4 address and default route observed.') && str_contains($boot->summary(), 'WAN address and gateway verified'));
expectBoot($boot->observe('Restoring confirmed firewall policy.'));
$digest = str_repeat('a', 64);
expectBoot(!$boot->observe('Confirmed firewall generation mistyped. IPv4 forwarding enabled.'));
expectBoot($boot->observe("Confirmed firewall generation $digest. IPv4 forwarding enabled.")
	&& str_contains($boot->summary(), 'Firewall policy verified, IPv4 routing enabled') && !str_contains($boot->summary(), $digest));
expectBoot(!$boot->observe('Confirmed firewall generation mistyped. IPv6 forwarding enabled.'));
expectBoot(!$boot->observe('IPv6 forwarding enabled.'));
expectBoot(!$boot->observe('DHCPv4 disabled in configuration.'));
expectBoot(!$boot->observe('Native resolver configuration check passed.'));
foreach ([
	"Confirmed firewall generation $digest. IPv6 forwarding enabled." => 'Firewall policy verified, IPv6 routing enabled',
	'DHCPv4 running with verified LAN binding.' => 'LAN DHCPv4 service verified',
	'Resolver running with verified configuration.' => 'DNS resolver verified',
	'Firewall log collector ready.' => 'Firewall logging ready',
] as $line => $stage) {
	expectBoot($boot->observe($line) && str_ends_with($boot->summary(), "$stage\n"));
	expectBoot(!$boot->observe($line) && !str_contains($boot->frame(80, 24), $digest));
}
expectBoot(!str_contains($boot->summary(), $digest));
$boot->finish(0);
expectBoot(str_ends_with($boot->summary(), "System startup complete\n"));
expectBoot(str_contains($boot->frame(80, 24), "\033[")
	&& str_contains($boot->frame(80, 24), '[' . str_repeat('=', 20) . ']'));
expectBoot(str_contains($boot->frame(80, 24), "\033[8;34H"));
$incomplete = new BootProgress();
$incomplete->observe('WARNING: private details');
$incomplete->finish(0);
expectBoot(str_contains($incomplete->summary(), 'Startup incomplete')
	&& !str_contains($incomplete->summary(), 'private') && !str_contains($incomplete->frame(40, 12), str_repeat('=', 20)));
$error = new BootProgress();
$error->observe('FreeSense configuration ready.');
$error->finish(1);
expectBoot(str_ends_with($error->summary(), "Startup incomplete\n"));
foreach ([
	'Routing operation failed:' => 'Firewall routing needs attention',
	'IPv6 routing startup failed:' => 'IPv6 routing needs attention',
	'DHCPv4 startup failed:' => 'LAN DHCPv4 service needs attention',
	'Resolver startup failed:' => 'DNS resolver needs attention',
	'Firewall log startup failed:' => 'Firewall logging needs attention',
] as $prefix => $stage) {
	$failed = new BootProgress();
	$failed->observe('FreeSense configuration ready.');
	expectBoot($failed->observe("$prefix private 192.0.2.11 $digest"));
	expectBoot(str_contains($failed->frame(80, 24), $stage) && !str_contains($failed->frame(80, 24), 'private'));
	$failed->finish(0);
	expectBoot(str_ends_with($failed->summary(), "$stage\nStartup completed with a warning\n")
		&& !str_contains($failed->summary(), '192.0.2.11') && !str_contains($failed->summary(), $digest));
}
echo "Boot progress, private diagnostics and console layout passed.\n";
