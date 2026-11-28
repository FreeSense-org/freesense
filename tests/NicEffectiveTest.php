<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Network\Nic\{AdapterSettings, EffectiveSettingsResolver, NicProfile};

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

$checks = 0;
function verify(bool $result, string $message): void {
	global $checks;
	$checks++;
	if (!$result) {
		throw new RuntimeException($message);
	}
}

$maps = [
	'firewall' => ['on','off','off','on','off','off'],
	'throughput' => ['on','on','on','on','off','off'],
	'latency' => ['on','off','off','on','off','off'],
	'capture' => ['off','off','off','off','off','off'],
];
foreach ($maps as $name => $values) {
	$p = NicProfile::from($name);
	verify(array_values($p->offloads()) === $values, "$name map");
	verify(array_keys($p->offloads()) === ['checksum','tso','lro','vlan','wol','ipsec'], "$name order");
	verify($p->helpKey() === "nic.profile.$name" && $p->label() !== '', "$name label");
}
verify(NicProfile::fromName('bogus') === NicProfile::Firewall && NicProfile::fromName(null) === NicProfile::Firewall, 'unknown profile falls back');
verify(NicProfile::fromName('capture') === NicProfile::Capture, 'known profile');

$r = new EffectiveSettingsResolver();
$none = AdapterSettings::defaults();
$e = $r->resolve('em0', NicProfile::Throughput, false, $none);
verify($e->offloads['tso'] === 'on' && $e->profile === NicProfile::Throughput, 'inherit');
$s = AdapterSettings::fromStored(['tso' => 'off', 'checksum' => 'off', 'wol' => 'on', 'lro' => 'bogus', 'vlan' => 'inherit']);
$e = $r->resolve('em0', NicProfile::Throughput, false, $s);
verify($e->offloads['tso'] === 'off' && $e->offloads['checksum'] === 'off' && $e->offloads['wol'] === 'on', 'override off/on');
verify($e->offloads['lro'] === 'on' && $e->offloads['vlan'] === 'on', 'bad stored value and inherit use the profile');
$e = $r->resolve('em0', NicProfile::Firewall, true, $none);
verify($e->offloads['checksum'] === 'off' && $e->offloads['vlan'] === 'on', 'imported checksum default');
$e = $r->resolve('em0', NicProfile::Firewall, true, AdapterSettings::fromStored(['checksum' => 'on']));
verify($e->offloads['checksum'] === 'on', 'adapter override beats imported default');
foreach (['vtnet0', 'VTNET1', 'ena0'] as $dev) {
	verify($r->checksumGuarded($dev), "$dev guarded");
	verify($r->resolve($dev, NicProfile::Firewall, false, $none)->offloads['checksum'] === 'off', "$dev checksum off");
	verify($r->resolve($dev, NicProfile::Firewall, false, AdapterSettings::fromStored(['checksum' => 'on']))->offloads['checksum'] === 'on', "$dev explicit on");
	verify($r->resolve($dev, NicProfile::Firewall, false, AdapterSettings::fromStored(['checksum' => 'off']))->offloads['checksum'] === 'off', "$dev explicit off");
}
verify(!$r->checksumGuarded('hn0') && !$r->checksumGuarded('em0') && $r->resolve('hn0', NicProfile::Firewall, false, $none)->offloads['checksum'] === 'on', 'hn not guarded');
verify($r->resolve('vtnet0', NicProfile::Firewall, false, $none)->offloads['tso'] === 'off', 'guard touches only checksum');

$st = AdapterSettings::fromStored(['mtu' => '9000', 'tuning' => ['queues' => 4, 'fc' => '0', 'rxds' => 'x', 'bogus' => '1', 'txds' => '123456']]);
verify($st->mtu === 9000 && $st->tuning === ['fc' => '0', 'queues' => '4'], 'lenient stored read');
verify(AdapterSettings::fromStored([])->mtu === null && AdapterSettings::fromStored(['mtu' => 'abc'])->mtu === null, 'no mtu');
verify(AdapterSettings::defaults()->fields() === ['checksum'=>'inherit','tso'=>'inherit','lro'=>'inherit','vlan'=>'inherit','wol'=>'inherit','ipsec'=>'inherit'], 'default fields');
verify($st->fields()['tuning'] === $st->tuning && $st->fields()['mtu'] === 9000, 'fields');

echo "NicEffectiveTest passed ($checks checks)\n";
