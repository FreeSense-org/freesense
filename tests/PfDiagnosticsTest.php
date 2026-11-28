<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\Pfctl;
use FreeSense\Firewall\Diagnostics\PfInfo;
use FreeSense\Firewall\Diagnostics\PfInfoFilter;
use FreeSense\Firewall\Diagnostics\PfInfoReport;
use FreeSense\Firewall\PfNumber;
use FreeSense\Firewall\Diagnostics\PfTop;
use FreeSense\Firewall\Diagnostics\PfTopExpression;
use FreeSense\Firewall\Diagnostics\PfTopFilter;
use FreeSense\Firewall\Diagnostics\SourceTracking;
use FreeSense\Firewall\Diagnostics\SourceTrackingFilter;
use FreeSense\Firewall\Diagnostics\StateTable;
use FreeSense\Firewall\Diagnostics\StatesSummary;
use FreeSense\Firewall\Diagnostics\StatesSummaryFilter;
use FreeSense\Http\FormError;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\ManagementRouter;
use FreeSense\Http\Diagnostics\PfDiagnosticsView;
use FreeSense\Http\Diagnostics\SourceTrackingForm;
use FreeSense\System\CommandOutput;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/FakePfFacts.php';
require_once __DIR__ . '/PfTextFixture.php';

function checkPf(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

function pfFails(callable $fn, string $expected, string $message): void {
	try {
		$fn();
	} catch (Throwable $failure) {
		if ($failure instanceof $expected) return;
		throw $failure;
	}
	throw new RuntimeException($message);
}

function fixture(string $name): string {
	return file_get_contents(__DIR__ . '/fixtures/pf/' . $name);
}

/** A recorded pfctl: maps the argument vector to its output and remembers every call. */
final class PfctlRecording {
	public array $calls = [];
	public int $exit = 0;
	public function __construct(public array $outputs) {}
	public function pfctl(): Pfctl {
		return new Pfctl(function (array $argv, int $max): CommandOutput {
			$this->calls[] = $argv;
			return new CommandOutput($this->exit, $this->outputs[implode(' ', array_slice($argv, 1))] ?? '');
		});
	}
}

// 1. pfInfo: the facts of a disabled filter (the recorded pfctl screens as fact rows), then an enabled one with interface statistics.
// The uptime counts back from a fixed clock; every rate is the counter over that uptime, as pfctl derived it.
$now = 1_800_000_000;
$disabled = PfInfo::fromStatus(PfTextFixture::status(fixture('info-disabled.txt'), $now), $now);
checkPf(preg_match('/\ADisabled for 0 days [0-9:]{8}\z/', $disabled['facts']['Status'] ?? '') === 1, 'The status fact was lost.');
checkPf(($disabled['facts']['Debug'] ?? '') === 'Urgent' && isset($disabled['facts']['Hostid'], $disabled['facts']['Reassemble']) && $disabled['facts']['Hostid'] === '0x20207474'
	&& $disabled['facts']['Reassemble'] === 'no', 'Facts on one line or without a section were lost.');
$sections = array_values(array_unique(array_column($disabled['counters'], 'section')));
// The helper's pf-status has no fragment table and no syncookie mode or water marks: those sections and rows are not shown.
checkPf($sections === ['State Table', 'Source Tracking Table', 'Counters', 'Limit Counters', 'Syncookies'], 'Unexpected sections: ' . json_encode($sections));
$match = array_values(array_filter($disabled['counters'], static fn(array $c): bool => $c['section'] === 'Counters' && $c['name'] === 'match'))[0];
checkPf($match === ['section' => 'Counters', 'name' => 'match', 'value' => '0', 'rate' => '0.0/s'], 'The counter row differs.');
$names = array_column(array_filter($disabled['counters'], static fn(array $c): bool => $c['section'] === 'Limit Counters'), 'name');
checkPf($names === ['max states per rule', 'max-src-states', 'max-src-nodes', 'max-src-conn', 'max-src-conn-rate', 'overload table insertion', 'overload flush states',
	'synfloods detected', 'syncookies sent', 'syncookies validated'], 'The limit counter names differ: ' . json_encode($names));
$active = array_values(array_filter($disabled['counters'], static fn(array $c): bool => $c['name'] === 'active'))[0];
checkPf($active['value'] === 'inactive' && $active['rate'] === '', 'A counter without a rate must keep an empty rate.');
$limits = PfInfo::limits(PfTextFixture::limits(fixture('limits.txt')));
checkPf($limits === ['states' => '100000', 'src-nodes' => '10000', 'frags' => '5000', 'table-entries' => '200000', 'anchors' => '512', 'eth-anchors' => '512'], 'Limits differ.');
$timeouts = PfInfo::timeouts(PfTextFixture::timeouts(fixture('timeouts.txt')));
checkPf($timeouts['tcp.established'] === '86400s' && $timeouts['adaptive.start'] === '60000 states' && count($timeouts) === 25
	&& !array_key_exists('No', $timeouts), 'Timeouts differ or include the ALTQ notice: ' . count($timeouts));
$interfaces = PfInfo::interfaces(PfTextFixture::interfaces(fixture('interfaces.txt')));
checkPf(array_keys($interfaces) === ['all', 'em0', 'epair', 'epair0a', 'epair0b', 'lo', 'lo0'] && $interfaces['em0']['references'] === '0'
	&& $interfaces['em0']['stats']['4']['inpass'] === ['0', '0'] && count($interfaces['lo0']['stats']['6']) === 4
	&& $interfaces['all']['cleared'] === 'Sun Nov 22 03:33:58 2026', 'Interface statistics differ: ' . json_encode($interfaces['all']['cleared']));

$enabled =
	"Status: Enabled for 1 days 02:03:04          Debug: Urgent\n\nState Table                          Total             Rate\n  current entries                       12               \n"
	. "  searches                        515292           5.5/s\nCounters\n  match                             75027           0.8/s\n"
	. "Interface Stats for em0               IPv4             IPv6\n  Bytes In                          4096              512\n  Bytes Out                         2048                0\n"
	. "  Packets In\n    Passed                            40               8\n    Blocked                            1               0\n";
$enabledStatus = PfTextFixture::status($enabled, $now);
$parsed = PfInfo::fromStatus($enabledStatus, $now);
$names = array_column($parsed['counters'], 'name');
checkPf(in_array('Bytes In (IPv4)', $names, true) && in_array('Packets In / Passed (IPv6)', $names, true)
	&& in_array('Packets In / Blocked (IPv4)', $names, true) && $parsed['counters'][0]['section'] === 'Interface Stats for em0'
	&& $parsed['counters'][0] === ['section' => 'Interface Stats for em0', 'name' => 'Bytes In (IPv4)', 'value' => '4096', 'rate' => ''],
	'Per-family interface statistics or their parent names changed: ' . json_encode($names));
$summary = PfInfo::summary($parsed['facts'], $parsed['counters'], ['states' => '100000']);
checkPf($summary === ['enabled' => true, 'status' => 'Enabled', 'since' => '1 days 02:03:04', 'stateEntries' => '12', 'stateLimit' => '100000',
	'searchRate' => '5.5/s', 'matches' => '75027', 'matchRate' => '0.8/s'], 'The tiles differ: ' . json_encode($summary));
checkPf(PfInfo::interfaces([]) === [] && PfInfo::fromStatus(['running' => true, 'since' => $now + 10], $now)['facts']['Status'] === 'Enabled for 0 days 00:00:00'
	&& PfInfo::fromStatus(['running' => true], $now)['facts']['Status'] === 'Enabled', 'An empty list or a status without an uptime differs.');
pfFails(fn() => PfInfo::fromStatus(['running' => true, 'since' => -1], $now), RuntimeException::class, 'A negative uptime was accepted.');
pfFails(fn() => PfInfo::fromStatus(['running' => true, 'counters' => ['match' => 'x']], $now), RuntimeException::class, 'A counter that is not a number was accepted.');
$text = PfInfo::text($parsed['facts'], $parsed['counters']);
checkPf(str_starts_with($text, 'Status: Enabled for 1 days 02:03:04') && str_contains($text, "\nState Table\n") && str_contains($text, 'searches') && str_contains($text, '5.5/s'),
	'The console text differs: ' . $text);
checkPf(PfNumber::text(1.8446744073709552e19) === '18446744073709551615' && PfNumber::text('18446744073709551615') === '18446744073709551615' && PfNumber::text(7) === '7',
	'Unsigned counters differ.');
foreach ([-1, 'x', '18446744073709551616', 1.0e30, null, '01'] as $bad) {
	pfFails(fn() => PfNumber::text($bad), RuntimeException::class, 'Accepted the counter ' . json_encode($bad));
}

$facts = new FakePfFacts();
$facts->status = PfTextFixture::status(fixture('info-disabled.txt'), $now);
$facts->limits = PfTextFixture::limits(fixture('limits.txt'));
$facts->timeouts = PfTextFixture::timeouts(fixture('timeouts.txt'));
$facts->interfaces = PfTextFixture::interfaces(fixture('interfaces.txt'));
$report = new PfInfoReport($facts, static fn(): int => $now);
$counters = $report->read(PfInfoFilter::fromInput([]));
checkPf($counters['view'] === 'counters' && $counters['summary']['status'] === 'Disabled' && $counters['summary']['stateLimit'] === '100000'
	&& $counters['matched'] === count($counters['rows']) && $counters['truncated'] === false && !isset($counters['summary']['Status'])
	&& !in_array('Status', array_column($counters['facts'], 0), true), 'Counters view differs.');
checkPf($facts->asked === ['pfStatus', 'pfLimits'], 'The counters view must only read the status and limit facts: ' . json_encode($facts->asked));
$search = $report->read(PfInfoFilter::fromInput(['filter' => 'SYNCOOKIES', 'section' => 'Syncookies']));
checkPf($search['matched'] === 2 && $search['rows'][0]['section'] === 'Syncookies', 'Search and section filters differ.');
checkPf($report->read(PfInfoFilter::fromInput(['section' => 'Counters', 'limit' => '3']))['truncated'] === true, 'The row limit did not truncate.');
$facts->asked = [];
$ifs = $report->read(PfInfoFilter::fromInput(['view' => 'interfaces', 'family' => 'ipv6', 'filter' => 'em']));
checkPf(count($ifs['rows']) === 1 && $ifs['rows'][0]['name'] === 'em0' && $ifs['rows'][0]['family'] === '6'
	&& $ifs['rows'][0]['inpass'] === ['0', '0'] && $facts->asked === ['pfStatus', 'pfLimits', 'pfInterfaces'], 'Interfaces view differs.');
$lim = $report->read(PfInfoFilter::fromInput(['view' => 'limits']));
checkPf($lim['limits'][0] === ['name' => 'states', 'value' => '100000'] && count($lim["timeouts"]) === 25 && $lim['rows'] === [], 'Limits view differs.');
$facts->fail = true;
pfFails(fn() => $report->read(PfInfoFilter::fromInput([])), RuntimeException::class, 'A failed helper must not produce a page.');
foreach ([['view' => 'x'], ['family' => 'ipv5'], ['limit' => 0], ['limit' => 1001], ['filter' => "a\nb"], ['filter' => str_repeat('a', 101)], ['section' => str_repeat('a', 65)],
	['unknown' => '1'], ['allRows' => 'maybe']] as $bad) {
	pfFails(fn() => PfInfoFilter::fromInput($bad), InvalidArgumentException::class, 'Accepted pfInfo input ' . json_encode($bad));
}
checkPf((function () {
	$filter = PfInfoFilter::fromInput(['allRows' => 'true']);
	return (new ReflectionProperty($filter, 'limit'))->getValue($filter) === 5000;
})(), 'All rows must use the shared 5000 row cap.');

// 2. pfTop filter expression.
function stateRow(array $over = []): array {
	return $over + ['interface' => 'em0', 'original_interface' => null, 'family' => 'inet', 'protocol' => 'tcp', 'direction' => 'out',
		'source' => '192.0.2.10:51000', 'destination' => '198.51.100.7:443', 'original_source' => null, 'original_destination' => null,
		'state' => 'ESTABLISHED:ESTABLISHED', 'rule' => 3, 'age' => 100, 'expires' => 86300, 'packets_in' => '5', 'packets_out' => '4',
		'bytes_in' => '9000', 'bytes_out' => '600'];
}
$accept = static fn(string $expression, array $row = []): bool => PfTopExpression::compile($expression)(stateRow($row));
checkPf($accept('tcp') && !$accept('udp') && $accept('proto tcp') && $accept('ip') && !$accept('ip6') && $accept('ip6', ['family' => 'inet6']),
	'Protocol and family terms differ.');
checkPf($accept('src host 192.0.2.10') && !$accept('src host 198.51.100.7') && $accept('dst host 198.51.100.7') && $accept('host 198.51.100.7'), 'Host terms differ.');
checkPf($accept('dst net 198.51.100.0/24') && !$accept('dst net 203.0.113.0/24') && $accept('net 192.0.2.0/24') && $accept('src net 192.0.2.10/32'), 'Network terms differ.');
checkPf($accept('dst port 443') && !$accept('src port 443') && $accept('port 51000') && $accept('src 192.0.2.10') && $accept('dst 443'), 'Port terms and implied kinds differ.');
checkPf($accept('out') && !$accept('in') && $accept('in', ['direction' => 'in']), 'Direction terms differ.');
checkPf($accept('tcp and dst port 443') && !$accept('tcp and dst port 80') && $accept('udp or dst port 443') && $accept('not udp') && !$accept('not tcp'), 'Boolean terms differ.');
checkPf($accept('udp and src port 1 or tcp') && !$accept('udp and (src port 1 or tcp)') && $accept('(udp or tcp) and out'), 'Precedence or parentheses differ.');
$v6 = ['family' => 'inet6', 'source' => '[2001:db8::1]:40000', 'destination' => '[2001:db8:1::53]:53', 'protocol' => 'udp'];
checkPf($accept('ip6 and dst net 2001:db8:1::/48 and dst port 53 and udp', $v6) && !$accept('dst net 2001:db8:2::/48', $v6)
	&& $accept('host 2001:db8::1', $v6) && !$accept('host 192.0.2.10', $v6), 'IPv6 terms differ.');
foreach (['', '   ', 'gw host 192.0.2.1', 'tcp and', 'and tcp', '(tcp', 'tcp)', 'src', 'src host', 'host example.org', 'host 192.0.2.0/24', 'net 192.0.2.0/33',
	'port 65536', 'port 01', 'bogus', 'src host 192.0.2.1 extra', 'tcp; rm -rf /', 'host 192.0.2.1`id`', str_repeat('tcp or ', 30) . 'udp',
		str_repeat('(', 12) . 'tcp' . str_repeat(')', 12),
	'not', 'proto', 'proto bogus'] as $bad) {
	pfFails(fn() => PfTopExpression::compile($bad), InvalidField::class, 'Accepted the pfTop expression ' . json_encode($bad));
}
foreach ([['view' => 'x'], ['sort' => 'x'], ['states' => '7'], ['states' => 'ALL'], ['filter' => 'gw host 192.0.2.1'], ['filter' => "tcp\n"],
	['limit' => '5'], ['view' => ['a']]] as $bad) {
	pfFails(fn() => PfTopFilter::fromInput($bad), InvalidArgumentException::class, 'Accepted pfTop input ' . json_encode($bad));
}
checkPf(PfTop::sum('18446744073709551615', '18446744073709551615') === '36893488147419103230' && PfTop::sum('0', '0') === '0' && PfTop::sum('999', '1') === '1000'
	&& PfTop::compare('10', '9') > 0 && PfTop::compare('9', '10') < 0 && PfTop::compare('18446744073709551615', '18446744073709551614') > 0, 'Unsigned counter arithmetic differs.');

// 3. The shared state reader: states with age and expiry, a sink, and the pfTop and summary views over the same stream.
function pfRecord(string $header, string $age = '00:02:40', string $expires = '24:00:01', string $packets = '4:2', string $bytes = '147:147',
	string $rule = '7', string $origif = 'em1'): string {
	$sequence = str_contains($header, ' tcp ') ? "   [123 + 456] wscale 8  [321 + 654] wscale 8\n" : '';
	return $header . "\n" . $sequence . "   age $age, expires in $expires, $packets pkts, $bytes bytes, anchor 3, rule $rule, log\n"
		. "   id: 1111111111111111 creatorid: 22222222\n   origif: $origif\n   rule: pass in quick inet from any to any keep state\n";
}
$records = [
	pfRecord('em0 tcp 198.51.100.1:52000 (192.0.2.2:40000) -> 203.0.113.5:443       ESTABLISHED:ESTABLISHED', '00:10:00', '23:59:00', '100:80', '9000:4000'),
	pfRecord('em0 tcp 198.51.100.1:52001 (192.0.2.3:40001) -> 203.0.113.5:443       ESTABLISHED:ESTABLISHED', '00:00:30', '23:59:30', '5:5', '500:300'),
	pfRecord('em0 udp 192.0.2.2:30400 (198.51.100.1:20400) <- 203.0.113.9:53       SINGLE:MULTIPLE', '00:00:05', '00:00:25', '1:1', '70:90', '8'),
	pfRecord('em1 udp 2001:db8:2::2[30401] <- 2001:db8:1::2[40402]       SINGLE:MULTIPLE', '01:00:00', '00:00:10', '2:2', '18446744073709551615:10', '0'),
	pfRecord('em1 icmp 192.0.2.2 <- 192.0.2.9       0:0', '00:00:01', '00:00:19', '1:1', '84:84', '9'),
];
$stateFacts = new FakePfFacts();
$stateFacts->states = PfTextFixture::states(implode('', $records));
try {
	$captured = [];
	$counts = (new StateTable(facts: $stateFacts))->read(\FreeSense\Firewall\Diagnostics\StateFilter::fromInput([]), static function (array $row) use (&$captured): void {
		$captured[] = $row;
	});
	checkPf(count($captured) === 5 && $counts['scanned'] === 5 && $counts['total'] === 5 && $counts['rows'] === [],
		'The sink did not receive every state or the rows were also kept.');
	checkPf($captured[0]['age'] === 600 && $captured[0]['expires'] === 86340 && $captured[3]['age'] === 3600 && $captured[3]['expires'] === 10, 'Age and expiry differ.');
	$plain = (new StateTable(facts: $stateFacts))->read(\FreeSense\Firewall\Diagnostics\StateFilter::fromInput([]));
	checkPf($plain['shown'] === 5 && $plain['rows'][0]['age'] === 600, 'The shared reader must still return rows, now with age and expiry.');
	$capped = (new StateTable(maxRecords: 2, facts: $stateFacts))->read(\FreeSense\Firewall\Diagnostics\StateFilter::fromInput([]), static function (): void {});
	checkPf($capped['scanned'] === 2 && $capped['total'] === null && $capped['reasons'] === ['records'], 'The sink must keep the record cap.');

	$unused = new FakePfFacts();
	$top = new PfTop(new StateTable(facts: $stateFacts), $unused);
	$view = fn(array $query): array => $top->read(PfTopFilter::fromInput($query));
	$default = $view([]);
	checkPf(array_column($default['columns'], 0) === ['proto', 'dir', 'source', 'destination', 'state', 'age', 'expires', 'packets', 'bytes']
		&& $default['scanned'] === 5 && $default['total'] === 5 && $default['matched'] === 5 && $default['shown'] === 5 && !$default['truncated'], 'Default view differs.');
	$column = static fn(array $result, string $key): array => array_column($result['rows'], $key);
	checkPf($column($default, 'bytes') === ['18446744073709551625', '13000', '800', '168', '160'] && $default['rows'][0]['source'] === '[2001:db8:1::2]:40402',
		'Bytes must sort largest first with exact unsigned sums: ' . json_encode($column($default, 'bytes')));
	checkPf($column($view(['sort' => 'age']), 'age') === [3600, 600, 30, 5, 1], 'Age must sort largest first.');
	checkPf($column($view(['sort' => 'exp']), 'expires') === [86370, 86340, 25, 19, 10], 'Expiry must sort largest first.');
	checkPf($column($view(['sort' => 'pkt']), 'packets') === ['180', '10', '4', '2', '2'], 'Packet sort differs.');
	checkPf($column($view(['sort' => 'src']), 'source') === ['192.0.2.9', '198.51.100.1:52000', '198.51.100.1:52001', '203.0.113.9:53', '[2001:db8:1::2]:40402'],
		'Source address sort differs: ' . json_encode($column($view(['sort' => 'src']), 'source')));
	checkPf($column($view(['sort' => 'dest']), 'destination') === ['192.0.2.2:30400', '192.0.2.2', '203.0.113.5:443', '203.0.113.5:443', '[2001:db8:2::2]:30401'],
		'Destination address sort differs.');
	checkPf($column($view(['sort' => 'dport']), 'source') === ['192.0.2.9', '198.51.100.1:52000', '198.51.100.1:52001', '203.0.113.9:53', '[2001:db8:1::2]:40402'],
		'Destination port sort differs (states without a port first, then ascending).');
	checkPf($column($view(['sort' => 'sport']), 'source') === ['192.0.2.9', '203.0.113.9:53', '[2001:db8:1::2]:40402', '198.51.100.1:52000', '198.51.100.1:52001'],
		'Source port sort differs.');
	$none = $view(['sort' => 'none']);
	checkPf($column($none, 'source') === ['198.51.100.1:52000', '198.51.100.1:52001', '203.0.113.9:53', '[2001:db8:1::2]:40402', '192.0.2.9'],
		'Sort none must keep the kernel order.');
	$limited = $view(['states' => '50', 'filter' => 'tcp and dst port 443']);
	checkPf($limited['matched'] === 2 && $limited['shown'] === 2 && array_unique(array_column($limited['rows'], 'proto')) === ['tcp'], 'The expression did not select the states.');
	$small = $top->read(PfTopFilter::fromInput(['states' => '50']));
	checkPf($small['shown'] === 5, 'The state limit must not cut a short list.');
	$long = $view(['view' => 'long', 'sort' => 'none']);
	checkPf($long['rows'][0]['translated'] === '192.0.2.2:40000 → 203.0.113.5:443' && $long['rows'][0]['interface'] === 'em0' && $long['rows'][0]['rule'] === 7
		&& $long['rows'][3]['translated'] === null, 'Long view differs: ' . json_encode($long['rows'][0]));
	$speed = $view(['view' => 'speed', 'sort' => 'none'])['rows'];
	checkPf($speed[0]['rate'] === 22 && $speed[0]['age'] === 600
		&& array_keys($speed[0]) === ['proto', 'dir', 'source', 'destination', 'age', 'bytes', 'rate'],
		'Speed view differs: ' . json_encode($speed[0]));
	$size = $view(['view' => 'size', 'sort' => 'none'])['rows'];
	checkPf($size[0]['average'] === 72 && $size[0]['packets'] === '180', 'Size view differs.');
	checkPf(array_keys($view(['view' => 'state'])['rows'][0]) === ['proto', 'dir', 'source', 'destination', 'state', 'expires']
		&& array_keys($view(['view' => 'time'])['rows'][0]) === ['proto', 'dir', 'source', 'destination', 'age', 'expires'], 'State and time views differ.');
	$many = array_map(static fn(int $n): string => pfRecord("em0 tcp 192.0.2.1:$n -> 203.0.113.5:443       ESTABLISHED:ESTABLISHED"), range(1000, 1060));
	$stateFacts->states = PfTextFixture::states(implode('', $many));
	$cut = $view(['states' => '50']);
	checkPf($cut['shown'] === 50 && $cut['matched'] === 61 && $cut['truncated'] && $cut['reasons'] === ['rows'],
		'The display limit differs: ' . json_encode([$cut['shown'], $cut['reasons']]));
	checkPf($view(['states' => 'all'])['shown'] === 61, 'All states must list everything the scan captured.');
	$stateFacts->states = PfTextFixture::states(implode('', $records));
	checkPf($unused->asked === [], 'State views must not read rules, labels or queues.');

	// Rules, labels and queues come from the typed facts.
	$rules = "@0 block drop in log all label \"Default deny rule\"\n  [ Evaluations: 100  Packets: 7  Bytes: 800  States: 0 ]\n  [ Inserted: uid 0 pid 12 State Creations: 0 ]\n"
		. "@1 pass out quick on em0 inet from any to any keep state\n  [ Evaluations: 5  Packets: 18446744073709551615  Bytes: 2  States: 3 ]\n";
	$labels = "Default deny rule 100 7 800 5 600 2 200 0 0\nuser rule with spaces 1 2 3 4 5 6 7 8 9\n";
	$pfFacts = new FakePfFacts();
	$pfFacts->rules = PfTextFixture::rules($rules);
	$pfFacts->labels = PfTextFixture::labels($labels);
	$pfFacts->queues = [['interface' => 'em0', 'name' => 'root_em0', 'parent' => '', 'scheduler' => 'cbq', 'bandwidth' => 100000000, 'interface_bandwidth' => 100000000,
		'priority' => 0, 'qlimit' => 50, 'flags' => 0, 'qid' => 1]];
	$pf = new PfTop(new StateTable(facts: $stateFacts), $pfFacts);
	$r = $pf->read(PfTopFilter::fromInput(['view' => 'rules', 'filter' => 'tcp']));
	checkPf(count($r['rows']) === 2 && $r['rows'][1]['packets'] === '18446744073709551615' && $r['rows'][0]['rule'] === 'block drop in log all label "Default deny rule"'
		&& $r['rows'][0]['evaluations'] === '100' && $r['rows'][1]['number'] === 1 && array_column($r['columns'], 0)[0] === 'number', 'Rules view differs.');
	$l = $pf->read(PfTopFilter::fromInput(['view' => 'label']));
	checkPf($l['rows'][0]['label'] === 'Default deny rule' && $l['rows'][0]['states'] === '0' && $l['rows'][1]['label'] === 'user rule with spaces'
		&& $l['rows'][1]['creations'] === '9', 'Label view differs: ' . json_encode($l['rows']));
	$q = $pf->read(PfTopFilter::fromInput(['view' => 'queue']));
	checkPf(str_starts_with($q['text'], 'queue root_em0 on em0 bandwidth 100Mb') && !str_contains($q['text'], 'ALTQ'), 'Queue view differs: ' . $q['text']);
	$pfFacts->queues = [];
	checkPf($pf->read(PfTopFilter::fromInput(['view' => 'queue']))['text'] === '', 'A kernel without ALTQ has no queue text.');
	checkPf($pfFacts->asked === ['pfRules', 'pfLabels', 'pfQueues', 'pfQueues'], 'The typed reads differ: ' . json_encode($pfFacts->asked));
	$pfFacts->rules = PfTextFixture::rules(implode('', array_map(static fn(int $n): string => "@$n pass all\n", range(0, 5100))));
	$capped = $pf->read(PfTopFilter::fromInput(['view' => 'rules']));
	checkPf($capped['matched'] === 5000 && $capped['truncated'] === true, 'The rule count cap differs.');
	$pfFacts->fail = true;
	pfFails(fn() => $pf->read(PfTopFilter::fromInput(['view' => 'rules'])), RuntimeException::class, 'A failed helper must not produce the rules.');

	// 4. States summary.
	$summaryReader = new StatesSummary(new StateTable(facts: $stateFacts));
	$bySource = $summaryReader->read(StatesSummaryFilter::fromInput([]));
	$addresses = array_column($bySource['rows'], 'address');
	// NAT: outbound states count under the internal address (192.0.2.2, 192.0.2.3), inbound ones under the displayed address.
	checkPf($bySource['states'] === 5 && $bySource['total'] === 5 && $bySource['sources'] === 5 && $bySource['destinations'] === 3 && $bySource['pairs'] === 5
		&& $addresses === ['192.0.2.2', '192.0.2.3', '192.0.2.9', '203.0.113.9', '2001:db8:1::2'] && array_unique(array_column($bySource['rows'], 'states')) === [1],
		'Source view differs: ' . json_encode($addresses));
	$byDestination = $summaryReader->read(StatesSummaryFilter::fromInput(['view' => 'destination', 'sort' => 'states']));
	checkPf(array_column($byDestination['rows'], 'states') === [2, 2, 1] && array_column($byDestination['rows'], 'address') === ['192.0.2.2', '203.0.113.5', '2001:db8:2::2'],
		'Destination view or states order differs: ' . json_encode(array_column($byDestination['rows'], 'address')));
	$tcp = $byDestination['rows'][1]['protocols'][0];
	$https = $tcp['destinationPorts'][0]['service'];
	checkPf($tcp['protocol'] === 'tcp' && $tcp['states'] === 2 && $tcp['destinationDistinct'] === 1 && $tcp['destinationPorts'][0]['port'] === '443'
		&& $tcp['destinationPorts'][0]['count'] === 2 && ($https === null || $https === 'https') && $tcp['sourceDistinct'] === 2
		&& array_column($tcp['sourcePorts'], 'port') === ['40000', '40001'], 'Protocol and port counts differ: ' . json_encode($tcp));
	$icmp = array_values(array_filter($byDestination['rows'][0]['protocols'], static fn(array $p): bool => $p['protocol'] === 'icmp'))[0];
	checkPf($icmp['states'] === 1 && $icmp['destinationDistinct'] === 0 && $icmp['sourcePorts'] === [], 'A state without ports must count no ports.');
	$total = $summaryReader->read(StatesSummaryFilter::fromInput(['view' => 'total']));
	$counted = array_sum(array_column($total['rows'], 'states'));
	checkPf($counted === 10, 'The total view counts both ends of every state: ' . $counted);
	$pair = $summaryReader->read(StatesSummaryFilter::fromInput(['view' => 'pair']));
	checkPf(in_array('192.0.2.2 → 203.0.113.5', array_column($pair['rows'], 'address'), true) && $pair['pairs'] === count($pair['rows']), 'Pair view differs.');
	checkPf(count($summaryReader->read(StatesSummaryFilter::fromInput(['filter' => 'ICMP']))['rows']) === 1, 'Protocol search differs.');
	checkPf(count($summaryReader->read(StatesSummaryFilter::fromInput(['filter' => '2001:db8']))['rows']) === 1, 'Address search differs.');
	$onlyOne = $summaryReader->read(StatesSummaryFilter::fromInput(['limit' => '1']));
	checkPf(count($onlyOne['rows']) === 1 && $onlyOne['truncated'] && $onlyOne['reasons'] === ['rows'] && $onlyOne['matched'] === count($addresses), 'The summary row limit differs.');
	foreach ([['view' => 'x'], ['sort' => 'x'], ['limit' => 0], ['filter' => "a\x00"]] as $bad) {
		pfFails(fn() => StatesSummaryFilter::fromInput($bad), InvalidArgumentException::class, 'Accepted summary input ' . json_encode($bad));
	}
	$stateFacts->states = [];
	checkPf($summaryReader->read(StatesSummaryFilter::fromInput([]))['rows'] === []
		&& $summaryReader->read(StatesSummaryFilter::fromInput([]))['states'] === 0, 'Empty table differs.');
} finally {
	// Nothing to clean: the states are synthetic rows.
}

// 5. Source tracking.
$sources = "192.0.2.2 -> 198.51.100.1 ( states 10, connections 1, rate 0.5/10s )\n2001:db8::2 -> 2001:db8:1::1 ( states 2, connections 0, rate 0.0/0s )\n"
	. "10.0.0.0/24 -> 198.51.100.1 ( states 1, connections 0, rate 0.0/0s )\nsomething unexpected\n";
$parsedSources = SourceTracking::entries(PfTextFixture::sources($sources));
checkPf(count($parsedSources['entries']) === 3 && $parsedSources['unparsed'] === 1 && $parsedSources['entries'][0] === ['source' => '192.0.2.2',
	'destination' => '198.51.100.1', 'states' => 10, 'connections' => 1, 'rate' => '0.5/10s', 'removable' => true]
	&& $parsedSources['entries'][2]['removable'] === false, 'Source tracking lines differ: ' . json_encode($parsedSources));
$sourceFacts = new FakePfFacts();
$sourceFacts->sources = PfTextFixture::sources($sources);
$tracking = new SourceTracking(facts: $sourceFacts);
$all = $tracking->read(SourceTrackingFilter::fromInput([]), true);
checkPf($all['total'] === 3 && $all['matched'] === 3 && $all['states'] === 13 && $all['sticky'] === true && !$all['truncated'], 'Source tracking read differs.');
checkPf($tracking->read(SourceTrackingFilter::fromInput(['filter' => '2001:DB8']), false)['matched'] === 1
	&& $tracking->read(SourceTrackingFilter::fromInput(['filter' => '.*']), false)['matched'] === 0,
	'The filter must be a literal case-insensitive search.');
checkPf($tracking->read(SourceTrackingFilter::fromInput(['limit' => '2']), false)['truncated'] === true, 'The source tracking limit differs.');
foreach ([['limit' => 1001], ['filter' => str_repeat('a', 101)], ['filter' => "a\r"], ['x' => 1]] as $bad) {
	pfFails(fn() => SourceTrackingFilter::fromInput($bad), InvalidArgumentException::class, 'Accepted source tracking input ' . json_encode($bad));
}
checkPf(SourceTracking::entries(PfTextFixture::sources(str_repeat("192.0.2.2 -> 198.51.100.1 ( states 1, connections 0, rate 0.0/0s )\n", 25000)))[
	'unparsed'] === 1, 'The line cap differs.');

// 6. Removal runs one fixed command and never reaches a shell.
$removal = new PfctlRecording([]);
$form = new SourceTrackingForm($removal->pfctl());
$directory = sys_get_temp_dir() . '/fs-pf-' . bin2hex(random_bytes(4));
mkdir($directory, 0700);
file_put_contents($directory . '/config.xml', '<freesense format="2.0"><system><user><name>admin</name></user></system><restapi><enable/></restapi></freesense>');
$store = new ConfigurationStore($directory);
$authorized = 0;
$result = $form->execute($store, ['source' => '192.0.2.2', 'destination' => '198.51.100.1'], static function (DOMDocument $doc) use (&$authorized) { ++$authorized; });
checkPf($result === ['removed' => true, 'source' => '192.0.2.2', 'destination' => '198.51.100.1'] && $authorized === 1
	&& $removal->calls === [['/sbin/pfctl', '-K', '192.0.2.2', '-K', '198.51.100.1']], 'Removal differs: ' . json_encode($removal->calls));
$denied = new PfctlRecording([]);
pfFails(fn() => (new SourceTrackingForm($denied->pfctl()))->execute($store, ['source' => '192.0.2.2', 'destination' => '198.51.100.1'],
	static function (): never { throw new FormError(403, 'forbidden', 'Access changed.'); }), FormError::class, 'A revoked grant must stop the removal.');
checkPf($denied->calls === [], 'pfctl ran before authorization.');
foreach ([['192.0.2.0/24', '198.51.100.1'], ['example.org', '198.51.100.1'], ['192.0.2.1 -k', '198.51.100.1'], ['192.0.2.1', '-F'],
	['', '198.51.100.1'], ['192.0.2.1', '198.51.100.1/32'],
	['fe80::1%em0', '198.51.100.1']] as [$source, $destination]) {
	$none = new PfctlRecording([]);
	pfFails(fn() => (new SourceTrackingForm($none->pfctl()))->execute($store, ['source' => $source, 'destination' => $destination], static function (): void {}),
		FormError::class, 'Removal accepted ' . json_encode([$source, $destination]));
	checkPf($none->calls === [], 'pfctl ran for rejected addresses.');
}
$failing = new PfctlRecording([]);
$failing->exit = 1;
try {
	(new SourceTrackingForm($failing->pfctl()))->execute($store, ['source' => '192.0.2.2', 'destination' => '198.51.100.1'], static function (): void {});
	throw new RuntimeException('A failed pfctl must be reported.');
} catch (FormError $error) {
	checkPf($error->status === 503 && !str_contains($error->getMessage(), 'pfctl'), 'The failure message must not expose the command.');
}
$schema = $form->schema();
checkPf($schema['method'] === 'PUT' && $schema['path'] === '/api/v1/diagnostics/states/sources/remove' && $schema['fields']['source']['required'] === true
	&& $schema['fields']['source']['format'] === 'ip' && $form->permission() === ApiPermission::RemoveSourceTracking, 'The remove descriptor differs.');
checkPf(ManagementRouter::systemCommands()[SourceTrackingForm::OPERATION] instanceof SourceTrackingForm, 'The remove command is not registered.');

// 7. Grants and routes.
$grant = static function (ApiPermission $permission, string $page, array $scopes = [], bool $readonly = false): bool {
	return $permission->permits([$page], $scopes, $readonly);
};
foreach ([[ApiPermission::PfInfo, 'page-diagnostics-pf-info'], [ApiPermission::PfTop, 'page-diagnostics-system-pftop'],
	[ApiPermission::StatesSummary, 'page-diagnostics-statessummary'], [ApiPermission::SourceTracking, 'page-diagnostics-sourcetracking'],
	[ApiPermission::RemoveSourceTracking, 'page-diagnostics-sourcetracking']] as [$permission, $page]) {
	checkPf($grant($permission, $page) && !$grant($permission, 'page-diagnostics-showstates') && !$grant($permission, 'page-diagnostics-routingtables'),
		"{$permission->value} must need exactly its own page grant.");
	checkPf($grant($permission, $page, ['diagnostics:read']) === !str_ends_with($permission->value, ':write') && $grant($permission, $page, ['diagnostics:write']),
		"{$permission->value} scope handling differs.");
	checkPf(!$grant($permission, $page, ['routing:read']), "{$permission->value} accepted an unrelated scope.");
}
checkPf(!$grant(ApiPermission::RemoveSourceTracking, 'page-diagnostics-sourcetracking', [], true)
	&& $grant(ApiPermission::SourceTracking, 'page-diagnostics-sourcetracking', [], true),
	'A read-only account may read but not remove.');
foreach (PfDiagnosticsView::PAGES as $page) {
	checkPf(ManagementRoute::resolve($page) === ManagementRoute::Shell, "$page must serve the shell.");
}
checkPf(ManagementRoute::resolve(PfDiagnosticsView::INFO_PATH) === ManagementRoute::PfInfo && ManagementRoute::resolve(PfDiagnosticsView::TOP_PATH) === ManagementRoute::PfTop
	&& ManagementRoute::resolve(PfDiagnosticsView::SUMMARY_PATH) === ManagementRoute::StatesSummary
	&& ManagementRoute::resolve(PfDiagnosticsView::SOURCES_PATH) === ManagementRoute::SourceTracking
	&& ManagementRoute::resolve(PfDiagnosticsView::SCRIPT) === ManagementRoute::PfScript
	&& ManagementRoute::PfScript->publicFile() === ['www/assets/diagnostics/pf.js', 'text/javascript'] && ManagementRoute::PfScript->permission() === null
	&& ManagementRoute::PfInfo->permission() === ApiPermission::PfInfo && ManagementRoute::SourceTracking->permission() === ApiPermission::SourceTracking
	&& ManagementRoute::PfTop->method() === 'GET', 'Route table differs.');

// 8. Through the router: authorization before any read, query handling, descriptors and unavailable native sources.
$directory = sys_get_temp_dir() . '/fs-pf-router-' . bin2hex(random_bytes(4));
mkdir($directory, 0700);
try {
	$secret = str_repeat('P', 43);
	$configuration = static fn (string $grant, string $scope, string $extra = ''): string => '<freesense format="2.0"><system>' . $extra . '<user><name>tester</name>'
		. '<priv>page-system-restapi-keys</priv><priv>' . $grant . '</priv></user></system><restapi><enable/><apitoken><username>tester</username><id>000000000001</id><scopes>'
		. $scope . '</scopes><hash>' . hash('sha256', $secret) . '</hash></apitoken></restapi></freesense>';
	$store = new ConfigurationStore($directory);
	$readCalls = [];
	$readers = ['info' => function (PfInfoFilter $f) use (&$readCalls): array { $readCalls[] = 'info'; return ['view' => 'counters', 'rows' => []]; },
		'top' => function (PfTopFilter $f) use (&$readCalls): array { $readCalls[] = 'top'; return ['view' => 'default', 'rows' => []]; },
		'summary' => function (StatesSummaryFilter $f) use (&$readCalls): array { $readCalls[] = 'summary'; return ['view' => 'source', 'rows' => []]; },
		'sources' => function (SourceTrackingFilter $f, bool $sticky) use (&$readCalls): array { $readCalls[] = 'sources:' . ($sticky ? 'on' : 'off');
			return ['rows' => [], 'sticky' => $sticky]; }];
	$router = new ManagementRouter(dirname(__DIR__) . '/src/usr/local', $directory, '', '', 0, pfReaders: $readers);
	$plain = new ManagementRouter(dirname(__DIR__) . '/src/usr/local', $directory, '', '', 0);
	$send = static function (ManagementRouter $target, string $method, string $uri, bool $auth = true) use ($secret): array {
		return $target->dispatch(['HTTP_HOST' => '127.0.0.1:8080', 'SERVER_PORT' => 8080, 'REMOTE_ADDR' => '127.0.0.1',
			'REQUEST_METHOD' => $method, 'REQUEST_URI' => $uri] + ($auth ? ['HTTP_AUTHORIZATION' => 'Bearer fsk_000000000001_' . $secret] : []))->packet();
	};
	$call = static fn (string $method, string $uri, bool $auth = true): array => $send($router, $method, $uri, $auth);
	$pages = [PfDiagnosticsView::INFO_PATH => ['page-diagnostics-pf-info', 'info'], PfDiagnosticsView::TOP_PATH => ['page-diagnostics-system-pftop', 'top'],
		PfDiagnosticsView::SUMMARY_PATH => ['page-diagnostics-statessummary', 'summary'], PfDiagnosticsView::SOURCES_PATH => ['page-diagnostics-sourcetracking', 'sources:off']];
	foreach ($pages as $uri => [$grantName, $expected]) {
		$store->save($configuration($grantName, 'diagnostics:read'));
		$readCalls = [];
		$ok = $call('GET', $uri);
		checkPf($ok['status'] === 200 && $readCalls === [$expected], "$uri read failed: " . json_encode($ok['body']) . json_encode($readCalls));
		$readCalls = [];
		$answers = [$call('GET', $uri . '?bogus=1')['status'], $call('GET', $uri . '?view=a&view=b')['status'], $call('GET', $uri . '?%zz=1')['status']];
		checkPf($answers === [422, 400, 400] || $answers === [400, 400, 400], "$uri accepted an undeclared, repeated or badly encoded field: " . json_encode($answers));
		checkPf($readCalls === [], "$uri read for invalid filters.");
		checkPf($call('POST', $uri)['status'] === 405, "$uri accepted POST.");
		foreach ([[$configuration('page-diagnostics-showstates', 'diagnostics:read'), 'the States grant'],
			[$configuration('page-diagnostics-routingtables', 'diagnostics:read'), 'the Routes grant'],
			[$configuration($grantName, 'routing:read'), 'another scope'], [$configuration('page-status-services', ''), 'no grant']] as [$xml, $why]) {
			$store->save($xml);
			checkPf($call('GET', $uri)['status'] === 403, "$uri admitted $why.");
		}
		checkPf($readCalls === [] && $call('GET', $uri, false)['status'] === 401, "$uri read before authorizing.");
	}
	// Page URLs keep their filters in the address and still open the shell.
	$store->save($configuration('page-diagnostics-system-pftop', 'diagnostics:read'));
	$shell = $call('GET', PfDiagnosticsView::TOP_PAGE . '?view=long&sort=age&filter=tcp');
	checkPf($shell['status'] === 200 && $shell['type'] === 'text/html', 'A page URL with filters must open the shell: ' . $shell['status']);
	checkPf($call('GET', PfDiagnosticsView::SCRIPT, false)['status'] === 200, 'The page script must be public.');
	// Sticky connections come from the configuration.
	$store->save($configuration('page-diagnostics-sourcetracking', 'diagnostics:read', '<lb_use_sticky/>'));
	$readCalls = [];
	$call('GET', PfDiagnosticsView::SOURCES_PATH);
	checkPf($readCalls === ['sources:on'], 'The sticky connections setting did not reach the page: ' . json_encode($readCalls));
	// Without an injected source the native reader reports unavailable instead of failing.
	if (PHP_OS !== 'FreeBSD') {
		foreach ($pages as $uri => [$grantName]) {
			$store->save($configuration($grantName, 'diagnostics:read'));
			$answer = $send($plain, 'GET', $uri);
			checkPf($answer['status'] === 503 && !str_contains(json_encode($answer['body']), 'pfctl'), "$uri leaked the native failure: " . json_encode($answer['body']));
		}
	}
	// The forms registry lists the reads and the remove command per grant.
	$forms = static function (string $xml) use ($store, $call): array {
		$store->save($xml);
		$data = $call('GET', '/api/v1/forms')['body']['data'];
		$data['operations'] = (array)$data['operations'];
		return $data;
	};
	$data = $forms($configuration('page-diagnostics-sourcetracking', 'diagnostics:write'));
	checkPf(isset($data['reads']['sourceTracking'], $data['operations']['removeSourceTracking'])
		&& !isset($data['reads']['pfInfo'], $data['reads']['pfTop'], $data['reads']['statesSummary'])
		&& $data['reads']['sourceTracking']['path'] === PfDiagnosticsView::SOURCES_PATH
			&& $data['reads']['sourceTracking']['rowLimits']['allLimit'] === 5000, 'The registry differs for the source tracking grant.');
	$data = $forms($configuration('page-diagnostics-sourcetracking', 'diagnostics:read'));
	checkPf(isset($data['reads']['sourceTracking']) && !isset($data['operations']['removeSourceTracking']), 'A read-only scope was offered the remove command.');
	$data = $forms($configuration('page-diagnostics-system-pftop', 'diagnostics:read'));
	checkPf(isset($data['reads']['pfTop']) && $data['reads']['pfTop']['fields']['states']['choices'] === ['50', '100', '200', '500', '1000', 'all']
		&& !isset($data['reads']['sourceTracking']),
		'The pfTop descriptor differs.');
	// Removal through the router: the write scope and page grant are required before any pfctl call.
	$store->save($configuration('page-diagnostics-sourcetracking', 'diagnostics:read'));
	checkPf($call('PUT', SourceTrackingForm::PATH)['status'] === 403, 'A read-only scope reached the removal.');
	$store->save($configuration('page-diagnostics-showstates', 'diagnostics:write'));
	checkPf($call('PUT', SourceTrackingForm::PATH)['status'] === 403, 'Another diagnostics grant reached the removal.');
	echo "PF diagnostics parsing, filters, expressions, reader sink, views, summary, source tracking, removal, grants, routes and router passed.\n";
} finally {
	foreach (glob("$directory/*") as $file) {
		is_dir($file) ? array_map('unlink', glob("$file/*")) && rmdir($file) : unlink($file);
	}
	rmdir($directory);
}
