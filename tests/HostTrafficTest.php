<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Status > Traffic Graph: the per-host rates from flow counters, the bounded sampler store and the page reader, on synthetic data. */

use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Diagnostics\HostCounterSource;
use FreeSense\Firewall\Diagnostics\HostRates;
use FreeSense\Firewall\Diagnostics\HostTraffic;
use FreeSense\Firewall\Diagnostics\PfHostCounterSource;
use FreeSense\Http\Diagnostics\TrafficGraphPage;
use FreeSense\System\PrivateServiceState;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/FakePfFacts.php';

function traffic_check(bool $condition, string $message): void {
	if (!$condition) throw new RuntimeException($message);
}
function flow(string $key, string $source, string $destination, int $sent, int $received, string $device = 'em0'): array {
	return ['key' => $key, 'interface' => $device, 'source' => $source, 'destination' => $destination, 'sent' => $sent, 'received' => $received];
}
function hostRow(array $rows, string $address): ?array {
	foreach ($rows as $row) if ($row['address'] === $address) return $row;
	return null;
}

// Rates: existing flow counts the added bytes, a new flow counts everything, a reset counter counts from zero, ended flows are not seen.
$before = HostRates::counters([flow('a', '192.168.1.10', '203.0.113.9', 1000, 9000), flow('b', '192.168.1.11', '203.0.113.9', 500, 500),
	flow('gone', '192.168.1.12', '203.0.113.7', 10, 10)]);
$after = [flow('a', '192.168.1.10', '203.0.113.9', 3000, 29000), flow('b', '192.168.1.11', '203.0.113.9', 100, 700),
	flow('new', '192.168.1.10', '198.51.100.1', 400, 0, 'em1')];
$rates = HostRates::rates($before, 2.0, $after);
$client = hostRow($rates['all'], '192.168.1.10');
traffic_check($client === ['address' => '192.168.1.10', 'in' => 10000, 'out' => 1200], 'Client rate: ' . json_encode($client));
$remote = hostRow($rates['all'], '203.0.113.9');
traffic_check($remote === ['address' => '203.0.113.9', 'in' => 1050, 'out' => 10100],
	'The remote host adds both flows: ' . json_encode($remote));
traffic_check(hostRow($rates['all'], '192.168.1.11') === ['address' => '192.168.1.11', 'in' => 100, 'out' => 50], 'A reset counter counts from zero.');
traffic_check(hostRow($rates['all'], '192.168.1.12') === null, 'An ended flow adds nothing.');
traffic_check($rates['all'][0]['address'] === '192.168.1.10' && array_keys($rates['devices']) === ['em0', 'em1']
	&& hostRow($rates['devices']['em1'], '192.168.1.10') === ['address' => '192.168.1.10', 'in' => 0, 'out' => 200], 'Busiest first, split by interface.');
traffic_check(HostRates::rates($before, 0.0, $after) === null && HostRates::rates($before, 61.0, $after) === null, 'An unusable interval gives no rates.');

// Bounds: hosts per list and interfaces.
$many = [];
for ($i = 0; $i < 150; $i++) $many[] = flow("k$i", '10.0.' . intdiv($i, 250) . '.' . ($i + 1), '10.9.9.9', 100 + $i, 0, 'if' . ($i % 40));
$bounded = HostRates::rates([], 1.0, $many);
traffic_check(count($bounded['all']) === HostRates::MAX_HOSTS && count($bounded['devices']) === HostRates::MAX_DEVICES, 'Hosts and interfaces are bounded.');

// Local hosts.
traffic_check(HostRates::isLocal('192.168.1.10') && HostRates::isLocal('172.31.0.1') && HostRates::isLocal('fd00::1') && HostRates::isLocal('fe80::1')
	&& !HostRates::isLocal('203.0.113.9') && !HostRates::isLocal('172.32.0.1') && !HostRates::isLocal('2001:db8::1') && !HostRates::isLocal('not an address'), 'Local ranges.');

// The kernel source: the projected endpoints, the keys and the first counter as what the source sent.
$facts = new FakePfFacts();
$fact = static fn(string $local, int $port, string $remote, array $bytes, string $device = 'em0'): array => ['id' => 1, 'creator' => 1, 'interface' => $device,
	'family' => str_contains($local, ':') ? 'inet6' : 'inet', 'protocol' => 6, 'direction' => 'out',
	'wire' => ['address0' => $remote, 'port0' => 443, 'address1' => $local, 'port1' => $port],
	'stack' => ['address0' => $remote, 'port0' => 443, 'address1' => $local, 'port1' => $port],
	'source_state' => 4, 'destination_state' => 4, 'rule' => 0, 'age' => 5, 'expires' => 60, 'packets' => ['3', '4'], 'bytes' => [(string)$bytes[0], (string)$bytes[1]]];
$facts->states = [$fact('192.168.1.10', 50000, '203.0.113.9', [1200, 34000]), $fact('fd00::10', 50001, '2001:db8::9', [10, 20]), ['broken' => true]];
$read = (new PfHostCounterSource($facts))->read();
traffic_check(count($read['states']) === 2 && !$read['truncated'], 'An unreadable state row is skipped.');
[$v4, $v6] = $read['states'];
traffic_check($v4['source'] === '192.168.1.10' && $v4['destination'] === '203.0.113.9' && $v4['sent'] === 1200 && $v4['received'] === 34000
	&& $v6['source'] === 'fd00::10' && $v6['destination'] === '2001:db8::9' && $v4['key'] !== $v6['key'] && strlen($v4['key']) === 16, 'Source projection: ' . json_encode($read));
traffic_check(PfHostCounterSource::host('[fd00::1]:80') === 'fd00::1' && PfHostCounterSource::host('10.0.0.1:80') === '10.0.0.1'
	&& PfHostCounterSource::host('10.0.0.1') === '10.0.0.1' && PfHostCounterSource::host('fd00::1') === 'fd00::1', 'Endpoint host.');
$capped = (new PfHostCounterSource($facts, 1))->read();
traffic_check(count($capped['states']) === 1 && $capped['truncated'], 'The read is capped.');

// The sampler: first read warms up, the second differences, a close read shares the stored result, a stale one starts over.
$directory = sys_get_temp_dir() . '/freesense-traffic-' . bin2hex(random_bytes(6));
mkdir($directory, 0700);
$directory = realpath($directory);
$flows = [flow('a', '192.168.1.10', '203.0.113.9', 1000, 9000)];
$reads = 0;
$source = new class($flows, $reads) implements HostCounterSource {
	public bool $truncated = false;
	public function __construct(public array $flows, public int &$reads) {}
	public function read(): array { $this->reads++; return ['states' => $this->flows, 'truncated' => $this->truncated]; }
};
$time = 1000.0;
$sampler = new HostTraffic($source, new PrivateServiceState($directory), static function () use (&$time): float { return $time; });
$first = $sampler->read();
traffic_check($first['warming'] && $first['all'] === [] && $reads === 1, 'The first read only stores counters.');
$time = 1000.25;
traffic_check($sampler->read() === $first && $reads === 1, 'Concurrent warm-up readers share the baseline.');
$time = 1002.0;
$source->flows = [flow('a', '192.168.1.10', '203.0.113.9', 3000, 29000)];
$second = $sampler->read();
traffic_check(!$second['warming'] && $second['elapsed'] === 2.0 && hostRow($second['all'], '192.168.1.10') === ['address' => '192.168.1.10', 'in' => 10000, 'out' => 1000] && $reads === 2, 'The second read has rates: ' . json_encode($second));
$time = 1002.5;
$again = $sampler->read();
traffic_check($again === $second && $reads === 2, 'A read within the minimum interval shares the stored result.');
$time = 1004.5;
$source->flows = [flow('a', '192.168.1.10', '203.0.113.9', 3500, 29000)];
$third = $sampler->read();
traffic_check(hostRow($third['all'], '192.168.1.10')['out'] === 200 && $reads === 3, 'The next sample differences against the stored counters.');
$time = 1004.5 + 120;
$stale = $sampler->read();
traffic_check($stale['warming'] && $stale['all'] === [], 'A stored sample that is too old is not differenced.');
$time = 1000.0;
traffic_check($sampler->read()['warming'], 'A clock that went back starts over.');
$stored = file_get_contents($directory . '/hosts.json');
traffic_check(strlen($stored) < HostTraffic::STORE_LIMIT && (fileperms($directory . '/hosts.json') & 0777) === 0600, 'The store is bounded and private.');
file_put_contents($directory . '/hosts.json', '{"at": "x"');
chmod($directory . '/hosts.json', 0600);
$time = 2000.0;
traffic_check($sampler->read()['warming'], 'A damaged store starts over.');
$source->truncated = true;
$time = 2005.0;
traffic_check($sampler->read()['truncated'], 'A capped state read is reported.');

// A busy table can return a different window of long-lived states on each poll.
$source->flows = [];
for ($i = 0; $i < PfHostCounterSource::MAX_STATES; $i++) {
	$source->flows[] = flow("flow$i", '192.168.1.10', '203.0.113.9', 5000000000, 0);
}
$time += 120;
$sampler->read();
$source->flows[0]['key'] = 'newly-visible';
$source->flows[1]['sent'] += 200;
$time += 2;
$window = $sampler->read();
traffic_check($window['truncated'] && hostRow($window['all'], '192.168.1.10')['out'] === 100,
	'A flow missing from a truncated baseline cannot contribute its lifetime bytes to this interval.');

// The page reader: interface, filter, sort and count over the sampler result.
$home = sys_get_temp_dir() . '/freesense-traffic-page-' . bin2hex(random_bytes(6));
mkdir($home, 0700);
$store = new ConfigurationStore($home);
$store->save('<freesense format="2.0"><system><timezone>UTC</timezone></system><interfaces>'
	. '<wan><enable/><descr>WAN</descr><if>em1</if><ipaddr>198.51.100.2</ipaddr><subnet>24</subnet><upstream4>198.51.100.1</upstream4></wan>'
	. '<lan><enable/><descr>LAN</descr><if>em0</if><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet></lan></interfaces></freesense>');
$directory = sys_get_temp_dir() . '/freesense-traffic-' . bin2hex(random_bytes(6));
mkdir($directory, 0700);
$directory = realpath($directory);
$time = 3000.0;
$source->truncated = false;
$source->flows = [flow('a', '192.168.1.10', '203.0.113.9', 0, 0), flow('b', '192.168.1.11', '203.0.113.9', 0, 0), flow('w', '192.168.1.10', '198.51.100.7', 0, 0, 'em1')];
$page = new TrafficGraphPage(new HostTraffic($source, new PrivateServiceState($directory), static function () use (&$time): float { return $time; }));
$get = static fn(array $query) => $page->read($store, $store->document(), TrafficGraphPage::PAGE, $query)->packet();
$warm = $get([])['body']['data'];
traffic_check($warm['warming'] === true && $warm['hosts'] === [] && $warm['interfaces']->lan === 'em0', 'The page reports the warm-up and the assigned interfaces.');
$time = 3001.0;
$source->flows = [flow('a', '192.168.1.10', '203.0.113.9', 100, 5000), flow('b', '192.168.1.11', '203.0.113.9', 3000, 100), flow('w', '192.168.1.10', '198.51.100.7', 7, 7, 'em1')];
$local = $get([]);
$data = $local['body']['data'];
traffic_check($local['status'] === 200 && $data['warming'] === false && array_column($data['hosts'], 'address') === ['192.168.1.10', '192.168.1.11']
	&& $data['hosts'][0]['in'] === 5007 && $data['hosts'][0]['out'] === 107 && $data['matched'] === 2
	&& $data['totals'] === ['in' => 5007 + 100, 'out' => 107 + 3000], 'Local hosts by download: ' . json_encode($data));
$everyone = $get(['filter' => 'all', 'sort' => 'out', 'count' => '2'])['body']['data'];
traffic_check(array_column($everyone['hosts'], 'address') === ['203.0.113.9', '192.168.1.11'] && $everyone['matched'] >= 4
	&& count($everyone['hosts']) === 2, 'Every host, by upload, limited: ' . json_encode($everyone['hosts']));
$wan = $get(['interface' => 'wan', 'filter' => 'all'])['body']['data'];
traffic_check(array_column($wan['hosts'], 'address') === ['192.168.1.10', '198.51.100.7'] || array_column($wan['hosts'], 'address') === ['198.51.100.7', '192.168.1.10'], 'One interface: ' . json_encode($wan['hosts']));
traffic_check($get(['interface' => 'opt9'])['status'] === 422, 'An unassigned interface is refused.');
$time += 2;
$source->flows = [];
for ($i = 1; $i <= 150; $i++) {
	$source->flows[] = flow("wide$i", "10.0.0.$i", '203.0.113.1', 500, 0);
}
$source->flows[] = flow('download', '10.1.1.1', '203.0.113.1', 0, 100);
$wide = $get(['filter' => 'local', 'count' => '1'])['body']['data'];
traffic_check($wide['matched'] === 151 && $wide['hosts'][0]['address'] === '10.1.1.1'
	&& $wide['totals'] === ['in' => 50, 'out' => 37500], 'Direction, count and totals must include hosts outside the combined top 100.');
$wideUpload = $get(['filter' => 'local', 'sort' => 'out', 'count' => '1'])['body']['data'];
traffic_check($wideUpload['matched'] === 151 && $wideUpload['hosts'][0]['out'] === 250, 'Cached wide samples retain both rankings.');
$broken = new TrafficGraphPage(new HostTraffic(new class implements HostCounterSource {
	public function read(): array { throw new RuntimeException('helper failed'); }
}, new PrivateServiceState($directory), static fn(): float => 4000.0));
traffic_check($broken->read($store, $store->document(), TrafficGraphPage::PAGE, [])->packet()['status'] === 503, 'A failing source is a 503, not a crash.');
echo "Traffic graph: host rates, sampler store, source projection and page reader passed.\n";
