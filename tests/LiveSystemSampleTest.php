<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiIdentity;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Live\LiveSubscription;
use FreeSense\Live\StatusWebSocket;
use FreeSense\Live\SystemSample;
use FreeSense\System\SystemStatus;

/* The live message list, the subscribe request, the permission per type and the system sample from tick deltas. */
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/FakeSystemFacts.php';
require_once __DIR__ . '/FakePfFacts.php';
function sampleCheck(bool $ok, string $reason): void {
	if (!$ok) {
		throw new RuntimeException($reason);
	}
}

// The closed list and the subscribe request.
sampleCheck(LiveSubscription::TYPES === ['interfaces', 'system'] && LiveSubscription::DEFAULT === ['interfaces'], 'The closed list changed unnoticed.');
sampleCheck(LiveSubscription::parse('{"subscribe":["system"]}') === ['system'], 'Single type refused.');
sampleCheck(LiveSubscription::parse('{"subscribe":["system","interfaces"]}') === ['interfaces', 'system'], 'Types not returned in list order.');
sampleCheck(LiveSubscription::parse('{"subscribe":[]}') === [], 'The empty (unsubscribe) request refused.');
foreach (['', 'subscribe', '[]', '{}', '{"subscribe":"system"}', '{"subscribe":{"a":"system"}}', '{"subscribe":["pf-counters"]}',
	'{"subscribe":["system","system"]}', '{"subscribe":["system","interfaces","interfaces"]}', '{"subscribe":[1]}', '{"subscribe":[null]}',
	'{"subscribe":["system"],"extra":1}', '{"subscribe":[["system"]]}', '{"subscribe":["System"]}', '{"subscribe":["system"]',
	'{"subscribe":' . str_repeat('[', 10) . str_repeat(']', 10) . '}', '{"subscribe":["system"]}' . str_repeat(' ', 120)] as $invalid) {
	sampleCheck(LiveSubscription::parse($invalid) === null, 'Invalid subscribe request accepted: ' . substr($invalid, 0, 40));
}

// A type needs the permission of its REST status read.
$xml = static fn(string $priv, string $scopes): string => '<freesense format="2.0"><system><user><name>reader</name><priv>page-system-restapi-keys</priv>' . $priv
	. '</user></system><restapi><enable/><apitoken><id>012345abcdef</id><username>reader</username><hash>' . hash('sha256', 'x')
	. "</hash><scopes>$scopes</scopes></apitoken></restapi></freesense>";
$resume = function (string $priv, string $scopes) use ($xml): ?ApiIdentity {
	$secret = rtrim(strtr(base64_encode(str_repeat('s', 32)), '+/', '-_'), '=');
	$document = ConfigurationDocument::parse(str_replace(hash('sha256', 'x'), hash('sha256', $secret), $xml($priv, $scopes)));
	return ApiIdentity::authenticate($document, 'Bearer fsk_012345abcdef_' . $secret, time());
};
sampleCheck(LiveSubscription::granted(null) === [], 'No identity must read nothing.');
sampleCheck(LiveSubscription::granted($resume('<priv>page-status-interfaces</priv>', 'status:read')) === ['interfaces'], 'Interfaces reader gained the system type.');
sampleCheck(LiveSubscription::granted($resume('<priv>page-dashboard-all</priv>', 'system:read')) === ['system'], 'Dashboard reader gained interfaces.');
sampleCheck(LiveSubscription::granted($resume('<priv>page-status-interfaces</priv><priv>page-dashboard-all</priv>', 'status:read, system:read')) === [
	'interfaces', 'system'], 'A full reader lost a type.');
sampleCheck(LiveSubscription::granted($resume('<priv>page-all</priv>', 'logs:read')) === [], 'A foreign scope granted a type.');

// CPU percentages from tick deltas (user, nice, system, interrupt, idle per core).
$before = [100, 0, 50, 10, 840, 200, 0, 50, 10, 740];
$after = [150, 10, 100, 20, 920, 300, 0, 70, 10, 820];
$cpu = SystemSample::cpu($after, $before);
// Totals: user 150, nice 10, system 70, interrupt 10, idle 160 over 400 ticks.
sampleCheck($cpu === ['user' => 37.5, 'nice' => 2.5, 'system' => 17.5, 'interrupt' => 2.5, 'idle' => 40.0, 'cores' => [60.0, 60.0]]
	|| ($cpu !== null && abs($cpu['user'] + $cpu['nice'] + $cpu['system'] + $cpu['interrupt'] + $cpu['idle'] - 100.0) < 0.2 && $cpu['cores'] === [60.0, 60.0]),
	'Tick deltas gave ' . json_encode($cpu));
sampleCheck(SystemSample::cpu($after, null) === null, 'The first sample must carry no percentages.');
sampleCheck(SystemSample::cpu($after, $after) === null, 'No elapsed ticks must carry no percentages.');
sampleCheck(SystemSample::cpu($after, [100, 0, 50, 10, 99999, 200, 0, 50, 10, 740]) === null, 'A counter that went backwards (wrap or reboot) was used.');
sampleCheck(SystemSample::cpu($after, [1, 2, 3, 4, 5]) === null, 'A changed core count was used.');
$idleCore = SystemSample::cpu([10, 0, 0, 0, 90, 5, 0, 0, 0, 5], [0, 0, 0, 0, 90, 0, 0, 0, 0, 5]);
sampleCheck($idleCore !== null && $idleCore['cores'] === [100.0, 100.0] && $idleCore['idle'] === 0.0, 'Busy cores misreported: ' . json_encode($idleCore));
$quiet = SystemSample::cpu([5, 0, 0, 0, 10, 0, 0, 0, 0, 7], [0, 0, 0, 0, 10, 0, 0, 0, 0, 0]);
sampleCheck($quiet !== null && $quiet['cores'][0] === 100.0 && $quiet['cores'][1] === 0.0, 'A core without busy ticks must read 0 percent.');
foreach ([null, 'x', [], [1, 2, 3], [1, 2, 3, 4, -5], [1, 2, 3, 4, '5'], ['a' => 1, 2, 3, 4, 5]] as $bad) {
	sampleCheck(SystemSample::ticks($bad) === null, 'Malformed tick list accepted: ' . json_encode($bad));
}
sampleCheck(SystemSample::ticks([1, 2, 3, 4, 5]) === [1, 2, 3, 4, 5], 'A valid tick list refused.');

// The whole sample from synthetic kernel facts.
$facts = new FakeSystemFacts(['kern.ostype' => 'FreeBSD', 'hw.pagesize' => '4096', 'vm.stats.vm.v_page_count' => '1000',
	'vm.stats.vm.v_inactive_count' => '100', 'vm.stats.vm.v_laundry_count' => '0', 'vm.stats.vm.v_free_count' => '300',
	'kern.cp_times' => $before, 'vm.uma.mbuf_cluster.stats.current' => 1234, 'kern.ipc.nmbclusters' => 500000]);
$facts->swap = ['devices' => 1, 'pages' => 100, 'used' => 10];
$facts->load = ['one' => 0.5, 'five' => 0.25, 'fifteen' => 0.1];
$pf = new FakePfFacts();
$pf->status = ['running' => true, 'states' => 321, 'counters' => [], 'traffic' => []];
$pf->limits = [['name' => 'src-nodes', 'limit' => 1], ['name' => 'states', 'limit' => 100000]];
$sample = new SystemSample(new SystemStatus('/nonexistent', '/nonexistent', $facts), $facts, $pf);
$first = $sample->collect(1000);
sampleCheck($first['cpu'] === null && $first['at'] === 1000 && $first['load'] === [0.5, 0.25, 0.1], 'First sample shape: ' . json_encode($first));
sampleCheck($first['memory'] === ['used_bytes' => 600 * 4096, 'total_bytes' => 1000 * 4096]
	&& $first['swap'] === ['total_bytes' => 100 * 4096, 'used_bytes' => 10 * 4096], 'Memory or swap: ' . json_encode($first));
sampleCheck($first['states'] === ['count' => 321, 'limit' => 100000] && $first['mbufs'] === ['clusters' => 1234, 'limit' => 500000], 'States or mbufs.');
$facts->values['kern.cp_times'] = $after;
$second = $sample->collect(1001);
sampleCheck($second['cpu'] !== null && $second['cpu']['cores'] === [60.0, 60.0] && $second['cpu']['idle'] === 40.0,
	'Second sample must carry the deltas: ' . json_encode($second['cpu']));
$limitCalls = count(array_filter($pf->asked, static fn(string $call): bool => $call === 'pfLimits'));
sampleCheck($limitCalls === 1, 'The state limit must be read once a minute, not each second.');
$facts->values['kern.cp_times'] = [900, 0, 900, 0, 9000, 900, 0, 900, 0, 9000];
sampleCheck($sample->collect(1100)['cpu'] === null, 'A gap beyond thirty seconds must restart the delta.');
$facts->values['kern.cp_times'] = [1, 0, 1, 0, 1, 1, 0, 1, 0, 1];
sampleCheck($sample->collect(1101)['cpu'] === null, 'A reboot (counters went backwards) must restart the delta.');
$pf->fail = true;
unset($facts->values['vm.uma.mbuf_cluster.stats.current']);
$degraded = $sample->collect(1102);
sampleCheck($degraded['states'] === null && $degraded['mbufs'] === null && is_array($degraded['memory']), 'Unavailable readings must be null without failing the sample.');
$noPf = (new SystemSample(new SystemStatus('/nonexistent', '/nonexistent', $facts), $facts))->collect(5);
sampleCheck($noPf['states'] === null, 'Without a packet filter reader the states reading must be null.');

// A client text frame: short UTF-8 only; fragmentation, binary, oversize and invalid UTF-8 close the stream.
$mask = 'abcd';
$masked = static fn(int $first, string $payload): string => chr($first) . chr(0x80 | strlen($payload)) . $mask . ($payload ^ substr(str_repeat($mask, 40), 0, strlen($payload)));
$buffer = $masked(0x81, '{"subscribe":["system"]}') . $masked(0x89, 'hi');
sampleCheck(StatusWebSocket::control($buffer) === [1, '{"subscribe":["system"]}'] && StatusWebSocket::control($buffer) === [10, 'hi'] && $buffer === '', 'Text then ping frames.');
foreach ([[$masked(0x01, 'x'), 1003], [$masked(0x82, 'x'), 1003], [$masked(0x81, "\xff\xfe"), 1007]] as [$frame, $code]) {
	[$op, $reason] = StatusWebSocket::control($frame);
	sampleCheck($op === 8 && unpack('n', $reason)[1] === $code, "Frame closed with the wrong code (expected $code).");
}
$long = "\x81" . chr(0x80 | 126) . pack('n', 200) . $mask . str_repeat('a', 200);
[$op, $reason] = StatusWebSocket::control($long);
sampleCheck($op === 8 && unpack('n', $reason)[1] === 1009, 'An oversize text frame must close with 1009.');
$partial = substr($masked(0x81, '{"subscribe":[]}'), 0, 8);
sampleCheck(StatusWebSocket::control($partial) === null, 'A partial frame must wait for the rest.');
echo "LiveSystemSampleTest OK\n";
