<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Network\Routing\IpForwarding;
use FreeSense\Network\Routing\Ipv6Router;
use FreeSense\Network\Interfaces\Ipv6Runtime;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Interfaces\StaticIpv6;
use FreeSense\Network\Interfaces\WanLease;
use FreeSense\System\CommandOutput;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';
require __DIR__.'/FakeNetworkFacts.php';
require_once __DIR__ . '/FakeSystemFacts.php';
require __DIR__ . '/fixtures/TestPacketFilter.php';

$dir = sys_get_temp_dir() . '/fs-ipv6-dhcp-return-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
		. '<wan><enable/><if>em1</if><ipaddr>dhcp</ipaddr><upstream4>dhcp</upstream4></wan></interfaces>'
		. '<firewall><rule id="11111111111111111111111111111111" enabled="true" interface="wan" action="pass"'
		. ' protocol="tcp" destination_port="443" source="any" destination="192.0.2.2"/></firewall></freesense>');
	$store->editDocument(static fn(DOMDocument $doc) => StaticIpv6::save($doc, '2001:db8:1::1/64', '2001:db8:2::1/64', 'fe80::1'));
	$approvedXml = $store->read();
	$expires = gmdate('w Y/m/d H:i:s', time() + 600);
	$lease = WanLease::observation("lease {\n  interface \"em1\";\n  fixed-address 198.51.100.2;\n  option subnet-mask 255.255.255.0;\n"
		. "  option routers 198.51.100.1;\n  expire $expires;\n}", 'em1', '198.51.100.2', 24, '198.51.100.1', time());
	$current = $lease;
	$observations = 0;
	$observe = static function () use (&$current, &$observations): ?WanLease {
		++$observations;
		return $current;
	};
	$kernel = new TestPacketFilter();
	$policy = new PolicyActivation($store, new ActivationJournal($dir), $kernel, $observe);
	$candidate = SavedCandidate::fromDocument($store->document(), lease: $lease);
	$openDigest = hash('sha256', $candidate->text);
	$policy->apply($openDigest);
	$current = null;
	$policy->reconcileDhcp();
	$closedDigest = hash('sha256', $candidate->closedLeasePolicy()->text);
	$kernelLoads = $kernel->loads;
	$snapshot = IfconfigFixture::collector(static fn(): string =>
		"em0: flags=1<UP,BROADCAST,RUNNING> mtu 1500\n\tstatus: active\n\tinet6 2001:db8:1::1/64\n"
		. "em1: flags=1<UP,BROADCAST,RUNNING> mtu 1500\n\tstatus: active\n\tinet6 2001:db8:2::1/64\n");
	$enabled = true;
	$writes = [];
	$forwarding = new FakeSystemFacts();
	$forwarding->resolver = static function (string $name) use (&$enabled): ?int {
		return match ($name) { 'net.inet6.ip6.forwarding' => (int)$enabled, 'net.fibs' => 1, default => null };
	};
	$net = new FakeNetworkFacts();
	$net->routes['inet6'] = [['destination' => '::', 'prefix' => 0, 'gateway' => 'fe80::1', 'flags' => ['U', 'G'], 'interface' => 'em1', 'mtu' => 0, 'weight' => 1, 'expire' => 0],
		['destination' => 'fe80::', 'prefix' => 64, 'gateway' => 'link#2', 'flags' => ['U'], 'interface' => 'em1', 'mtu' => 0, 'weight' => 1, 'expire' => 0]];
	$run = static function (array $args) use (&$enabled, &$writes): CommandOutput {
		$writes[] = $args;
		if ($args === ['/sbin/sysctl', 'net.inet6.ip6.forwarding=0'] || $args === ['/sbin/sysctl', 'net.inet6.ip6.forwarding=1']) {
			$enabled = str_ends_with($args[1], '=1');
		} elseif ($args[0] !== '/sbin/ifconfig') {
			throw new LogicException('Unexpected IPv6 write.');
		}
		return new CommandOutput(0, '');
	};
	$router = new Ipv6Router($policy, new IpForwarding($run, 6, $forwarding), new Ipv6Runtime($snapshot, $run, $forwarding, $net));
	$before = $observations;
	verifyActivation($router->start() === $closedDigest && $enabled && $writes === [] && $observations === $before
		&& $kernel->loads === $kernelLoads, 'Restart touched the live IPv6 dataplane or re-observed the withdrawn IPv4 lease.');
	$enabled = false;
	verifyActivation($router->start() === $closedDigest && $enabled && $kernel->loads === $kernelLoads,
		'Disabled IPv6 forwarding failed to start with the exact withdrawn policy.');
	$writes = [];
	$current = $lease;
	$policy->reconcileDhcp();
	verifyActivation($router->start() === $openDigest && $enabled && $writes === [], 'An approved IPv4 reopen interrupted IPv6.');
	$current = null;
	$policy->reconcileDhcp();
	$store->save(str_replace('destination_port="443"', 'destination_port="8443"', $approvedXml));
	rejectActivation(fn() => $router->start(), DomainException::class);
	verifyActivation(!$enabled, 'Withdrawn mode accepted an unreviewed change to another rule.');
	$store->save(str_replace('2001:db8:1::1', '2001:db8:3::1', $approvedXml));
	rejectActivation(fn() => $router->start(), DomainException::class);
	verifyActivation(!$enabled, 'Changed routed IPv6 network reused an old confirmation.');
	// Confirm a non-DHCP generation. Its ordinary strict saved-to-native match must still hold.
	$static = str_replace('<ipaddr>dhcp</ipaddr><upstream4>dhcp</upstream4>',
		'<ipaddr>198.51.100.2</ipaddr><subnet>24</subnet><upstream4>198.51.100.1</upstream4>', $approvedXml);
	$store->save($static);
	$staticDigest = hash('sha256', SavedCandidate::fromDocument($store->document())->text);
	$policy->apply($staticDigest);
	verifyActivation($router->start() === $staticDigest && $enabled, 'Static IPv4 policy failed valid IPv6 startup.');
	$store->save(str_replace('destination_port="443"', 'destination_port="8443"', $static));
	rejectActivation(fn() => $router->start(), DomainException::class);
	verifyActivation(!$enabled, 'Ordinary static saved-policy mismatch enabled IPv6 forwarding.');
	echo "IPv6 startup and idempotent restart preserved withdrawn/open IPv4 phases and rejected unconfirmed policy/binding changes.\n";
} finally {
	foreach (glob("$dir/*") as $file) {
		unlink($file);
	}
	rmdir($dir);
}
