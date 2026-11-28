<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Network\Nic\{AdapterReadings, FreeBsdNicQueries};
use FreeSense\Network\Interfaces\InterfaceAssignment;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/FakeSystemFacts.php';
require_once __DIR__ . '/FakeProcessFacts.php';
require_once __DIR__ . '/FakeNetworkFacts.php';
require_once __DIR__ . '/FakePfFacts.php';

function verify(bool $condition, string $reason): void {
	if (!$condition) {
		throw new RuntimeException($reason);
	}
}

$tree = [];
foreach (explode("\n", trim(file_get_contents(__DIR__ . '/fixtures/adapter.sysctl'))) as $line) {
	[$oid, $value] = explode('=', $line, 2);
	$tree[$oid] = ctype_digit($value) ? (int)$value : $value;
}
$expected = json_decode(file_get_contents(__DIR__ . '/fixtures/adapter.json'), true, flags: JSON_THROW_ON_ERROR);
// Every direction and family reports its own counters: family 4 has 4 packets and 400 bytes, family 6 has 6 and 600.
$cells = [];
foreach (['in', 'out'] as $direction) {
	foreach ([4, 6] as $family) {
		foreach (['pass', 'block'] as $action) {
			$cells[(string)$family][$direction . $action] = ['packets' => $family, 'bytes' => $family * 100];
		}
	}
}
$pfFacts = new FakePfFacts();
$pfFacts->interfaces = [['name' => 'igc1', 'flags' => [], 'cleared' => 0, 'references' => 0, 'stats' => $cells]];
$facts = new FakeSystemFacts($tree);
$processes = (new FakeProcessFacts())->process(77, 'dhclient', ['args' => ['dhclient: igc10']])
	->process(78, 'dhclient', ['args' => ['dhclient: igc1 [priv]']]);
$network = new FakeNetworkFacts();
$network->stations['igc1'] = [['mac' => '02:00:00:00:00:01', 'aid' => 1, 'channel' => 6, 'rate' => '54M', 'rssi' => '-51']];
$queries = new FreeBsdNicQueries($facts, $processes, $network, $pfFacts);
$reader = $queries->adapter('igc1');
verify($reader?->hardware === $expected['hardware'] && $reader->counters === $expected['counters'], 'reference driver identity, PCI and queue counters');
verify($queries->adapter('igc1') === $reader && $facts->asked === ['dev.igc.1.*'], 'per-request adapter reuse');
verify(AdapterReadings::parse('dev.igc.2', 'igc', $tree) === null && AdapterReadings::parse('dev.igc.1', 'igc', []) === null, 'absent adapter');
verify($queries->adapter('igc1.4') === null && $facts->asked === ['dev.igc.1.*'], 'virtual device skips driver tree');
verify($pfFacts->asked === [], 'driver identity and counters need no packet filter read');
$assignment = InterfaceAssignment::fromConfig('wan', ['if' => 'igc1', 'ipaddr' => 'dhcp'], 'igc1');
$entry = ['kind' => 'wireless', 'link' => ['state' => 'up']];
$extra = $queries->details($assignment, $entry);
foreach (['in', 'out'] as $direction) {
	foreach (['block', 'pass'] as $action) {
		verify($extra[$direction . 'bytes' . $action] === 1000 && $extra[$direction . 'pkts' . $action] === 10,
			'PF sums both families independently of output order');
	}
}
verify($extra['dhcplink'] === 'down', 'only an exact dhclient title for this device counts (igc10 and [priv] do not)');
$processes->process(79, 'dhclient', ['args' => ['dhclient: igc1']]);
$extra = $queries->details($assignment, $entry);
verify($extra['adapter_counters'] === $expected['counters'] && $extra['dhcplink'] === 'up' && $extra['rate'] === '54M'
	&& $extra['rssi'] === '-51' && $extra['bssid'] === '02:00:00:00:00:01', 'driver, wireless and DHCP detail');
verify(in_array('pfInterfaces:igc1', $pfFacts->asked, true) && !in_array('pfInterfaces', $pfFacts->asked, true), 'PF only reads one interface');
$partial = new FakePfFacts();
$partial->interfaces = [['name' => 'igc1', 'flags' => [], 'cleared' => 0, 'references' => 0, 'stats' => ['4' => ['inpass' => ['packets' => 0, 'bytes' => 0]]]]];
$failure = new FreeBsdNicQueries(new FakeSystemFacts(), new FakeProcessFacts(), new FakeNetworkFacts(), $partial);
$extra = $failure->details($assignment, $entry);
verify($extra === ['adapter_counters' => [], 'dhcplink' => 'down'], 'partial PF results unknown, absence distinct from zero');
$refused = new FakeNetworkFacts();
$refused->fail = true;
$extra = (new FreeBsdNicQueries(new FakeSystemFacts(), new FakeProcessFacts(), $refused, new FakePfFacts()))->details($assignment, $entry);
verify(!isset($extra['rate'], $extra['rssi'], $extra['bssid']), 'an unreadable station list leaves the wireless readings unknown');
$broken = new FakeProcessFacts();
$broken->fail = true;
$failedPf = new FakePfFacts();
$failedPf->fail = true;
$failure = new FreeBsdNicQueries(new FakeSystemFacts(), $broken, new FakeNetworkFacts(), $failedPf);
verify($failure->details($assignment, $entry) === ['adapter_counters' => []], 'packet filter and process failure is unknown');
$before = count($pfFacts->asked);
$invalid = InterfaceAssignment::fromConfig('wan', ['if' => '-all'], '-all');
verify($queries->details($invalid, $entry) === [] && count($pfFacts->asked) === $before, 'no invalid device reaches a probe');
$rows = new FakeSystemFacts();
$rows->interfaceRows = [
	['name' => 'igc0', 'counters' => ['in_bytes' => 93, 'in_drops' => 0, 'out_drops' => 3, 'out_errors' => -1]],
	['name' => 'igc1', 'counters' => ['in_packets' => 5, 'in_errors' => 1, 'in_bytes' => 6, 'in_drops' => 2, 'out_packets' => 7,
		'out_errors' => 0, 'out_bytes' => 8, 'out_drops' => 9, 'collisions' => 4]],
	['name' => 'lo0'],
];
$traffic = new FreeBsdNicQueries($rows);
verify($traffic->interfaceTraffic() === [
	'igc0' => ['inbytes' => 93, 'iqdrops' => 0, 'oqdrops' => 3],
	'igc1' => ['inpkts' => 5, 'inerrs' => 1, 'inbytes' => 6, 'outpkts' => 7, 'outerrs' => 0, 'outbytes' => 8, 'collisions' => 4, 'iqdrops' => 2, 'oqdrops' => 9],
], 'preserve separate input and output drop counters, missing fields and rows without counters');
$rows->interfaceResolver = static fn(): array => throw new RuntimeException('refused');
verify($traffic->interfaceTraffic() === [] && $failure->interfaceTraffic() === [], 'unavailable interface counters');
echo "FreeBSD adapter, PF, DHCP and wireless query contracts OK\n";
