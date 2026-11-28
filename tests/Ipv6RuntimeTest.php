<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Network\Interfaces\Ipv6Runtime;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Interfaces\StaticIpv6;
use FreeSense\System\CommandOutput;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';
require_once __DIR__.'/FakeSystemFacts.php';
require __DIR__.'/FakeNetworkFacts.php';
$doc = ConfigurationDocument::parse('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if></lan>'
	. '<wan><enable/><if>em1</if></wan></interfaces></freesense>');
StaticIpv6::save($doc, '2001:db8:1::1/64', '2001:db8:2::1/64', 'fe80::1');
$settings = StaticIpv6::fromDocument($doc);
$up = $addressed = ['em0' => false, 'em1' => false];
$v4 = false;
$advertisements = false;
$disabled = false;
$fibs = 1;
$gateway = null;
$writes = [];
$snapshot = IfconfigFixture::collector(static function () use (&$up, &$addressed, &$v4, &$advertisements, &$disabled): string {
	$text = '';
	foreach ($up as $name => $active) {
		$flags = $active ? 'UP,BROADCAST,RUNNING' : 'BROADCAST';
		$text .= "$name: flags=1<$flags> mtu 1500\n\tstatus: " . ($active ? 'active' : 'no carrier') . "\n";
		if ($v4) { $text .= "\tinet 192.0.2.1/24\n"; }
		if ($addressed[$name]) { $text .= "\tinet6 " . ($name === 'em0' ? '2001:db8:1::1' : '2001:db8:2::1') . "/64\n"; }
		$text .= "\tnd6 options=1<" . ($advertisements ? 'ACCEPT_RTADV' : ($disabled ? 'IFDISABLED' : 'AUTO_LINKLOCAL')) . ">\n";
	}
	return $text;
});
$run = static function (array $args) use (&$up, &$addressed, &$gateway, &$fibs, &$writes): CommandOutput {
	$writes[] = $args;
	if ($args[0] === '/sbin/ifconfig') {
		if ($args[2] === 'up') { $up[$args[1]] = true; }
		if (end($args) === 'alias') { $addressed[$args[1]] = true; }
	} elseif ($args === ['/sbin/route', '-n', 'add', '-inet6', 'default', 'fe80::1%em1', '-ifp', 'em1']) {
		$gateway = 'fe80::1%em1';
	} else { throw new LogicException('Unexpected IPv6 native write.'); }
	return new CommandOutput(0, '');
};
$system = new FakeSystemFacts();
$system->resolver = static function (string $name) use (&$fibs): ?int { return $name === 'net.fibs' ? $fibs : null; };
$net = new FakeNetworkFacts();
$net->routeResolver = static function (string $family, ?int $fib) use (&$gateway): array {
	$row = static fn(string $destination, int $prefix, string $gw, array $flags): array => ['destination' => $destination, 'prefix' => $prefix, 'gateway' => $gw,
		'flags' => $flags, 'interface' => 'em1', 'mtu' => 0, 'weight' => 1, 'expire' => 0];
	return $family === 'inet6' ? array_values(array_filter([$gateway === null ? null : $row('::', 0, explode('%', $gateway)[0], ['U', 'G']),
		$row('fe80::', 64, 'link#2', ['U'])])) : [];
};
$runtime = new Ipv6Runtime($snapshot, $run, $system, $net);
$refused = static function () use ($runtime, $settings, &$writes): void {
	try { $runtime->prepare($settings); } catch (RuntimeException) {
		if ($writes !== []) { throw new LogicException('A preflight refusal changed a link.'); }
		return;
	}
	throw new LogicException('A conflicting IPv6 owner was accepted.');
};
$fibs = 2; $refused(); $fibs = 1;
$v4 = true; $refused(); $v4 = false;
$advertisements = true; $refused(); $advertisements = false;
$gateway = 'fe80::3%em1'; $refused(); $gateway = null;
$runtime->prepare($settings);
$runtime->verify($settings);
if (!$up['em0'] || !$up['em1'] || !$addressed['em0'] || !$addressed['em1'] || $gateway !== 'fe80::1%em1') {
	throw new RuntimeException('A blank IPv6-only link or its scoped gateway did not come up.');
}
$disabled = true;
try {
	$runtime->verify($settings);
	throw new LogicException('A disabled IPv6 link was reported ready.');
} catch (RuntimeException) {
}
echo "Static IPv6 blank-link startup, scoped route readback and preflight ownership refusals passed.\n";
