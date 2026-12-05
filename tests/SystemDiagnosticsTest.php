<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Aliases\AliasTables;
use FreeSense\Firewall\Diagnostics\PfTables;
use FreeSense\Firewall\Diagnostics\TableDiagnostic;
use FreeSense\Firewall\Diagnostics\TableFilter;
use FreeSense\Http\Diagnostics\DiagnosticReaders;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\ManagementRouter;
use FreeSense\Http\ScalarInput;
use FreeSense\Http\Diagnostics\SmartTestForm;
use FreeSense\Http\Diagnostics\TableChangeForm;
use FreeSense\System\ActivityFilter;
use FreeSense\System\CommandOutput;
use FreeSense\System\ProcessActivity;
use FreeSense\System\SmartDiagnostic;
use FreeSense\System\SmartQuery;
use FreeSense\System\SmartReport;
use FreeSense\System\TopReport;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/FakeSystemFacts.php';
require_once __DIR__ . '/FakePfFacts.php';

function sd(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

function sdThrows(string $class, callable $call, string $message): Throwable {
	try {
		$call();
	} catch (Throwable $error) {
		sd($error instanceof $class, "$message (got " . $error::class . ': ' . $error->getMessage() . ')');
		return $error;
	}
	throw new RuntimeException($message);
}

$fixture = static fn(string $name): string => (string)file_get_contents(__DIR__ . "/fixtures/system/$name");

// 1. top: the real FreeBSD 16 screen from the amd64 guest, and a hand-written busy screen with command lines.
$guest = TopReport::parse($fixture('top-guest.txt'));
sd($guest['summary']['load'] === [0.21, 0.16, 0.10] && $guest['summary']['uptime'] === '0+09:03:58' && $guest['summary']['threads'] === 304
	&& $guest['summary']['cpuIdle'] === 99.7 && str_starts_with($guest['summary']['states'], '9 running') && $guest['summary']['swap']['total'] === 1073741824
	&& $guest['summary']['memory']['free'] === 5381 * 1048576 && $guest['summary']['memory']['active'] === 8204 * 1024, 'The guest summary was not parsed.');
sd(count($guest['rows']) === 34 && $guest['rows'][0] === ['pid' => 11, 'user' => 'root', 'priority' => 199, 'nice' => 'ki31', 'size' => '0B', 'sizeBytes' => 0,
	'resident' => '128K', 'residentBytes' => 131072, 'state' => 'CPU3', 'time' => '541:59', 'cpu' => 99.56, 'command' => '[idle{idle: cpu3}]'], 'The first guest row differs.');
$last = end($guest['rows']);
sd($last['command'] === '[intr{irq12: psm0}]' && $last['priority'] === -55 && $last['state'] === 'WAIT',
	'A negative priority or kernel thread row was lost (the C column is dropped).');
$busy = TopReport::parse($fixture('top-busy.txt'));
sd($busy['summary']['load'] === [1.52, 0.98, 0.61] && $busy['summary']['memory']['laundry'] === 2 * 1073741824 && $busy['summary']['memory']['free'] === (int)(2.5 * 1073741824)
	&& $busy['summary']['swap']['free'] === 4000 * 1048576 && count($busy['rows']) === 6, 'The busy summary or row count differs.');
sd($busy['rows'][0]['command'] === '/usr/local/sbin/php-fpm: pool www (php-fpm)' && $busy['rows'][0]['cpu'] === 88.21
	&& $busy['rows'][3]['nice'] === '-10' && $busy['rows'][4]['time'] === '1:23:45' && $busy['rows'][4]['command'] === 'sleep 60', 'A command line or time was altered.');
sdThrows(RuntimeException::class, static fn() => TopReport::parse($fixture('top-malformed.txt')), 'A malformed thread row was accepted.');
sdThrows(RuntimeException::class, static fn() => TopReport::parse("last pid: 1;\n"), 'Output without the thread table was accepted.');
sdThrows(RuntimeException::class, static fn() => TopReport::parse("  PID USERNAME PRI NICE SIZE RES STATE C TIME WCPU COMMAND\n 1 root 1 0 0B 0B x 0 0:00 0.00% a\n"),
	'A screen without a load average was accepted.');
sd(TopReport::bytes('5382M') === 5382 * 1048576 && TopReport::bytes('0B') === 0 && TopReport::bytes('1.5G') === (int)(1.5 * 1073741824)
	&& TopReport::bytes('12') === null && TopReport::bytes('5X') === null, 'Size parsing differs.');

// 2. System Activity query, fixed argument vector, filtering before the display limit.
$topCalls = [];
$activity = new ProcessActivity(static function (array $argv, ?int $max = null) use (&$topCalls, $fixture): CommandOutput {
	$topCalls[] = [$argv, $max];
	return new CommandOutput(0, $fixture('top-busy.txt'));
});
$result = $activity->read(ActivityFilter::fromInput([]));
sd($topCalls === [[['/usr/bin/timeout', '-k', '1', '10', '/usr/bin/top', '-b', '-a', '-H', '-S', '999'], 262144]], 'top must run once with the pinned options and a byte bound.');
sd($result['total'] === 6 && $result['matched'] === 6 && !$result['truncated'] && str_contains($result['raw'], 'load averages'), 'The unfiltered read differs.');
$result = $activity->read(ActivityFilter::fromInput(['busy' => 'yes']));
sd(array_column($result['rows'], 'pid') === [1021, 1033, 0], 'The busy filter must keep only threads using CPU.');
sd(count($activity->read(ActivityFilter::fromInput(['busy' => 'no']))['rows']) === 3, 'The idle filter differs.');
sd(array_column($activity->read(ActivityFilter::fromInput(['filter' => 'PHP-FPM']))['rows'], 'pid') === [1021], 'The search must match the command case-insensitively.');
sd(array_column($activity->read(ActivityFilter::fromInput(['filter' => 'www']))['rows'], 'pid') === [1021, 1033], 'The search must match the user and the command.');
$limited = $activity->read(ActivityFilter::fromInput(['limit' => '2']));
sd(count($limited['rows']) === 2 && $limited['matched'] === 6 && $limited['truncated'], 'The limit must follow the filter and report truncation.');
sd(count($activity->read(ActivityFilter::fromInput(['limit' => '2', 'allRows' => 'true']))['rows']) === 6, 'All rows must override the preset.');
foreach ([['busy' => 'maybe'], ['limit' => '0'], ['limit' => '1000'], ['limit' => '02'], ['allRows' => 'yes'], ['filter' => "a\nb"],
	['filter' => str_repeat('x', 101)], ['sort' => 'cpu']] as $bad) {
	sdThrows(InvalidArgumentException::class, static fn() => ActivityFilter::fromInput($bad), 'Accepted an invalid activity query: ' . json_encode($bad));
}
sdThrows(RuntimeException::class, static fn() => (new ProcessActivity(static fn() => new CommandOutput(1, '')))->read(ActivityFilter::fromInput([])),
	'A failed top was reported as an empty list.');
sdThrows(RuntimeException::class, static fn() => (new ProcessActivity(static fn() => throw new RuntimeException('private')))
	->read(ActivityFilter::fromInput([])), 'A top that cannot start was hidden.');

// 3. smartctl: documented ATA, NVMe and SCSI layouts, plus the exit status bit mask.
$ata = SmartReport::summarize($fixture('smartctl-ata-x.txt'));
sd($ata['health'] === 'passed' && $ata['info']['model'] === 'Samsung based SSDs' && $ata['info']['firmware'] === 'RVT04B6Q'
	&& $ata['info']['capacity'] === '250,059,350,016 bytes [250 GB]' && $ata['info']['support'] === 'Available - device has SMART capability.'
	&& $ata['temperature'] === 29 && $ata['powerOnHours'] === 12345 && count($ata['attributes']) === 7, 'The ATA summary differs: ' . json_encode($ata));
sd($ata['attributes'][1] === ['id' => 9, 'name' => 'Power_On_Hours', 'flag' => '0x0032', 'value' => 97, 'worst' => 97, 'threshold' => 0, 'type' => 'Old_age',
	'updated' => 'Always', 'failed' => '', 'raw' => '12345', 'atRisk' => false], 'An ATA attribute row differs.');
sd(end($ata['attributes'])['id'] === 197, 'The attribute table must stop at the blank line.');
$failing = SmartReport::summarize($fixture('smartctl-ata-failing.txt'));
sd($failing['health'] === 'failed' && $failing['attributes'][0]['failed'] === 'FAILING_NOW' && $failing['attributes'][0]['atRisk']
	&& !$failing['attributes'][1]['atRisk'] && $failing['temperature'] === 40, 'A failing drive was not reported.');
$nvme = SmartReport::summarize($fixture('smartctl-nvme-x.txt'));
sd($nvme['health'] === 'passed' && $nvme['temperature'] === 38 && $nvme['info']['model'] === 'INTEL SSDPEKNW512G8' && $nvme['attributes'] === []
	&& $nvme['info']['capacity'] === '512,110,190,592 [512 GB]', 'The NVMe summary differs.');
$scsi = SmartReport::summarize($fixture('smartctl-scsi-health.txt'));
sd($scsi['health'] === 'passed' && $scsi['temperature'] === 31 && $scsi['info']['model'] === 'ST900MM0006'
	&& $scsi['info']['rotation'] === '10520 rpm', 'The SCSI summary differs.');
$none = SmartReport::summarize($fixture('smartctl-unsupported.txt'));
sd($none['health'] === 'unknown' && $none['temperature'] === null && $none['powerOnHours'] === null && $none['attributes'] === []
	&& $none['info']['support'] === 'Unavailable - device lacks SMART capability.', 'An unsupported drive must not claim a health state.');
sd(SmartReport::summarize("SMART overall-health self-assessment test result: PASSEDX\n")['health'] === 'failed', 'Only the exact word PASSED means passed.');
sd(SmartReport::exitFlags(0) === [] && count(SmartReport::exitFlags(2)) === 1 && str_contains(SmartReport::exitFlags(2)[0], 'could not be opened')
	&& count(SmartReport::exitFlags(8 | 64 | 128)) === 3 && str_contains(SmartReport::exitFlags(124)[0], 'time limit') && count(SmartReport::exitFlags(124)) === 1
	&& SmartReport::exitFlags(256) === [] && SmartReport::exitFlags(-1) === [], 'The exit status mask differs.');

// 4. SmartDiagnostic: drive discovery, fixed argument vectors, honest unavailable and refusal states.
$native = [];
$command = static function (array $argv, ?int $max = null) use (&$native, $fixture): CommandOutput {
	$native[] = $argv;
	if ($argv === ['/usr/sbin/diskinfo', '-v', '/dev/nda0']) return new CommandOutput(0, $fixture('diskinfo-nvme.txt'));
	if ($argv === ['/usr/sbin/diskinfo', '-v', '/dev/da0']) return new CommandOutput(0, $fixture('diskinfo-da0.txt'));
	if ($argv === ['/usr/sbin/diskinfo', '-v', '/dev/cd0']) return new CommandOutput(1, '');
	if (($argv[0] ?? '') === '/usr/bin/timeout' && ($argv[4] ?? '') === SmartDiagnostic::SMARTCTL) {
		if ($max !== 262144) throw new LogicException('smartctl output must be bounded.');
		return new CommandOutput(str_ends_with(end($argv), '/da0') ? 4 : 0, $fixture('smartctl-ata-x.txt'));
	}
	throw new LogicException('Unexpected native command: ' . implode(' ', $argv));
};
sd(SmartDiagnostic::parseDisks("nda0 da0 cd0 da0 md0\n") === ['nda0', 'da0', 'cd0', 'md0'] && SmartDiagnostic::parseDisks('') === []
	&& SmartDiagnostic::controller($fixture('diskinfo-nvme.txt')) === 'nvme0' && SmartDiagnostic::controller($fixture('diskinfo-da0.txt')) === null,
	'Drive discovery parsing differs.');
sd(count(SmartDiagnostic::parseDisks(implode(' ', array_map(static fn(int $i): string => "da$i", range(1, 80))))) === 32, 'The drive list must be bounded.');
$diskFacts = new FakeSystemFacts(['kern.disks' => 'nda0 da0 cd0 da0']);
$smart = new SmartDiagnostic($command, static fn(): bool => true, $diskFacts);
sd($smart->drives() === ['nvme0', 'da0'], 'An NVMe disk is addressed through its controller and a missing device is skipped.');
$overview = $smart->read(SmartQuery::fromInput([]));
sd($overview['installed'] && $overview['drives'] === ['nvme0', 'da0'] && $overview['result'] === null
	&& array_keys($overview['views']) === ['info', 'logs', 'tests'] && $overview['views']['tests']['short'] === 'Short Test'
	&& count($overview['views']['info']) === 6 && count($overview['views']['logs']) === 12, 'The overview differs.');
$native = [];
$info = $smart->read(SmartQuery::fromInput(['device' => 'da0', 'view' => 'info', 'type' => 'x']));
sd(end($native) === ['/usr/bin/timeout', '-k', '1', '30', '/usr/local/sbin/smartctl', '-x', '/dev/da0'], 'The information view runs smartctl -x with a time limit.');
sd($info['result']['title'] === 'All SMART and Non-SMART Information of da0' && $info['result']['exitCode'] === 4 && count($info['result']['flags']) === 1
	&& $info['result']['summary']['health'] === 'passed' && str_contains($info['result']['output'], 'Samsung SSD 860 EVO'), 'The information result differs.');
$native = [];
$smart->read(SmartQuery::fromInput(['device' => 'nvme0', 'view' => 'logs', 'type' => 'nvmelog']));
sd(end($native) === ['/usr/bin/timeout', '-k', '1', '30', '/usr/local/sbin/smartctl', '-l', 'nvmelog', '/dev/nvme0'], 'A log runs smartctl -l <log>.');
$native = [];
$smart->read(SmartQuery::fromInput(['device' => 'da0']));
sd(end($native)[5] === '-x', 'The default information type is the pinned first choice.');
$native = [];
$smart->read(SmartQuery::fromInput(['device' => 'da0', 'view' => 'logs']));
sd(end($native)[5] === '-l' && end($native)[6] === 'error', 'The default log is the pinned first choice.');
foreach ([['device' => 'sda0'], ['device' => 'da1'], ['device' => 'nda0'], ['device' => 'cd0']] as $unknown) {
	$native = [];
	$error = sdThrows(InvalidField::class, static fn() => $smart->read(SmartQuery::fromInput($unknown)), 'A drive outside the live list was accepted.');
	sd($error->field === 'device' && !array_filter($native, static fn(array $argv): bool => ($argv[4] ?? '') === SmartDiagnostic::SMARTCTL), 'smartctl ran for an unlisted drive.');
}
foreach ([['device' => 'da0;id'], ['device' => '/dev/da0'], ['device' => 'da0 '], ['device' => ''], ['view' => 'test'],
	['view' => 'logs', 'type' => 'x'], ['view' => 'info', 'type' => 'error'],
	['type' => 'bogus'], ['type' => 'a b'], ['device' => 'da0', 'extra' => '1']] as $bad) {
	sdThrows(InvalidArgumentException::class, static fn() => SmartQuery::fromInput($bad), 'Accepted an invalid S.M.A.R.T. query: ' . json_encode($bad));
}
// Without smartmontools the page reports the unavailable state and runs no smartctl command.
$native = [];
$missing = (new SmartDiagnostic($command, static fn(): bool => false, $diskFacts))->read(SmartQuery::fromInput(['device' => 'da0']));
sd(!$missing['installed'] && $missing['result'] === null && $missing['drives'] === ['nvme0', 'da0']
	&& !array_filter($native, static fn(array $argv): bool => ($argv[0] ?? '') === '/usr/bin/timeout'), 'The unavailable state must not run smartctl.');
sdThrows(RuntimeException::class, static fn() => (new SmartDiagnostic($command, static fn(): bool => false, $diskFacts))->control('da0', 'short'),
	'A test started without smartctl.');
foreach ([126, 127] as $code) {
	$cannotStart = new SmartDiagnostic(static fn(array $argv) => match (true) {
		$argv[0] === '/usr/sbin/diskinfo' => new CommandOutput(0, 'x'), default => new CommandOutput($code, '')}, static fn(): bool => true,
			new FakeSystemFacts(['kern.disks' => 'da0']));
	sdThrows(RuntimeException::class, static fn() => $cannotStart->read(SmartQuery::fromInput(['device' => 'da0'])), "smartctl exit $code was shown as a drive result.");
}
sdThrows(RuntimeException::class, static fn() => (new SmartDiagnostic(static fn() => new CommandOutput(1, ''), static fn(): bool => true,
	new FakeSystemFacts()))->drives(), 'A failed drive list was reported as no drives.');
$utf8 = new SmartDiagnostic(static fn(array $argv) => match (true) {
	$argv[0] === '/usr/sbin/diskinfo' => new CommandOutput(0, 'x'),
	default => new CommandOutput(0, "bad \xff byte")}, static fn(): bool => true, new FakeSystemFacts(['kern.disks' => 'da0']));
sdThrows(RuntimeException::class, static fn() => $utf8->read(SmartQuery::fromInput(['device' => 'da0'])), 'Output that is not UTF-8 was returned.');
// Self-tests and aborts.
$native = [];
$started = $smart->control('da0', 'short');
sd(end($native) === ['/usr/bin/timeout', '-k', '1', '30', '/usr/local/sbin/smartctl', '-t', 'short', '/dev/da0']
	&& $started['title'] === 'Short Test on da0', 'A self-test runs smartctl -t <type>.');
$native = [];
$aborted = $smart->control('da0', null);
sd(end($native) === ['/usr/bin/timeout', '-k', '1', '30', '/usr/local/sbin/smartctl', '-X', '/dev/da0'] && $aborted['title'] === 'Abort tests on da0',
	'An abort runs smartctl -X.');
foreach (['quick', 'Short', '', 'short;x'] as $type) {
	sdThrows(InvalidField::class, static fn() => $smart->control('da0', $type), "Accepted self-test type '$type'.");
}
sdThrows(InvalidField::class, static fn() => $smart->control('da9', 'short'), 'A self-test was started on an unlisted drive.');

// 5. Tables: only FreeSense-owned tables, native flags, filtering before the limit, writes only on non-constant tables.
$constA = 'fs20a_0123456789abcdef01234567';
$constB = 'fs20a_89abcdef0123456789abcdef';
$loose = 'fs20a_00000000000000000000d1a9';
$pf = ['tables' => ['c-a-r--' . "\t" . $constA, 'c-a-r--' . "\t" . $constB, '-pa----' . "\t" . $loose, '-pa----' . "\t" . 'foreignapp'],
	'members' => [$constA => ['10.0.0.0/8', '192.0.2.1', '192.0.2.0/24', '2001:db8::/32', '2001:db8:1::5'], $constB => [], $loose => ['198.51.100.7', '198.51.100.0/24']]];
$pfLog = [];
// The kernel's tables as typed facts, rebuilt from $pf after every change: flags as names, members as address, prefix and negation.
$pfFacts = new FakePfFacts();
$syncPf = static function () use (&$pf, $pfFacts): void {
	$letters = ['c' => 'const', 'p' => 'persist', 'a' => 'active', 'i' => 'inactive', 'r' => 'referenced', 'h' => 'anchored', 'C' => 'counters'];
	$pfFacts->tables = array_map(static function (string $record) use ($letters): array {
		[$flags, $name] = explode("\t", $record);
		$names = [];
		foreach (str_split($flags) as $letter) {
			if (isset($letters[$letter])) $names[] = $letters[$letter];
		}
		return ['name' => $name, 'anchor' => '', 'flags' => $names, 'addresses' => 0, 'rules' => 0, 'anchors' => 0, 'created' => 0, 'matches' => 0, 'misses' => 0];
	}, $pf['tables']);
	$pfFacts->tableAddresses = array_map(static fn(array $members): array => array_map(static function (string $member): array {
		[$address, $prefix] = array_pad(explode('/', $member, 2), 2, null);
		return ['address' => $address, 'prefix' => $prefix === null ? (str_contains($address, ':') ? 128 : 32) : (int)$prefix, 'not' => false];
	}, $members), $pf['members']);
};
$syncPf();
$pfctl = static function (array $argv, ?int $max = null) use (&$pf, &$pfLog, $syncPf): CommandOutput {
	$pfLog[] = $argv;
	if ($argv[0] !== '/sbin/pfctl' || $max === null) throw new LogicException('Unexpected or unbounded pf command.');
	$rest = array_slice($argv, 1);
	// Reads come from the typed facts; pfctl only changes tables.
	if ($rest[0] === '-t' && $rest[2] === '-T') {
		$name = $rest[1];
		if (!isset($pf['members'][$name])) return new CommandOutput(255, '');
		if ($rest[3] === 'delete') {
			$pf['members'][$name] = array_values(array_diff($pf['members'][$name], [$rest[4]]));
			$syncPf();
			return new CommandOutput(0, '');
		}
		if ($rest[3] === 'flush') {
			$pf['members'][$name] = [];
			$syncPf();
			return new CommandOutput(0, '');
		}
	}
	throw new LogicException('Unexpected pfctl command: ' . implode(' ', $argv));
};
$tables = new PfTables($pfctl, $pfFacts);
$failingPf = new FakePfFacts();
$failingPf->fail = true;
$listing = $tables->listing();
sd($listing['ignored'] === 1 && array_keys($listing['tables']) === [$loose, $constA, $constB] && $listing['tables'][$loose] === '-pa----'
	&& $listing['tables'][$constA] === 'c-a-r--',
	'Only FreeSense-owned tables are listed; others are counted.');
sd(PfTables::constant('c-a-r--') && !PfTables::constant('-pa----'), 'The constant flag differs.');
sdThrows(RuntimeException::class, static fn() => $tables->entries('foreignapp'), 'A table outside FreeSense ownership was read.');
sdThrows(RuntimeException::class, static fn() => (new PfTables(null, $failingPf))->listing(), 'A failed table query was reported as no tables.');
$garbage = new FakePfFacts();
$garbage->tables = [['flags' => []]];
sdThrows(RuntimeException::class, static fn() => (new PfTables(null, $garbage))->listing(), 'An unrecognized table record was accepted.');
$garbage->tables = [['name' => $constA, 'anchor' => 'sub', 'flags' => []]];
sdThrows(RuntimeException::class, static fn() => (new PfTables(null, $garbage))->listing(), 'A table of another anchor was listed.');
$garbage->tableAddresses[$constA] = [['address' => 'not-an-address', 'prefix' => 32, 'not' => false]];
sdThrows(RuntimeException::class, static fn() => (new PfTables(null, $garbage))->entries($constA), 'An unrecognized entry was shown.');
$garbage->tableAddresses[$constA] = [['address' => '192.0.2.1', 'prefix' => 32, 'not' => true]];
sdThrows(RuntimeException::class, static fn() => (new PfTables(null, $garbage))->entries($constA), 'A negated entry was shown.');
$garbage->tableAddresses[$constA] = [['address' => '192.0.2.0', 'prefix' => 24, 'not' => false],
	['address' => '2001:db8::', 'prefix' => 32, 'not' => false], ['address' => '2001:db8::1', 'prefix' => 128, 'not' => false]];
sd((new PfTables(null, $garbage))->entries($constA) === ['192.0.2.0/24', '2001:db8::/32', '2001:db8::1'], 'Entries are shown as pfctl -T show prints them.');
sd(PfTables::flagText(['flags' => ['const', 'active', 'referenced']]) === 'c-a-r--'
	&& PfTables::flagText(['flags' => ['persist', 'active', 'inactive', 'anchored', 'counters']]) === '-pai-hC',
	'The table flag letters differ.');
sdThrows(RuntimeException::class, static fn() => PfTables::flagText(['flags' => 'const']), 'Flags that are not a list were accepted.');
$diagnostic = new TableDiagnostic($tables);
$labels = [$constA => 'Office'];
$view = $diagnostic->read(TableFilter::fromInput([]), $labels);
sd(array_column($view['tables'], 'label') === ['Office', $loose, $constB] && $view['tables'][0]['kind'] === 'alias' && $view['tables'][0]['constant'] === true
	&& $view['tables'][1]['kind'] === 'system' && $view['tables'][1]['constant'] === false && $view['ignored'] === 1, 'The table picker differs: ' . json_encode($view['tables']));
sd($view['table']['name'] === $constA && $view['table']['total'] === 5 && $view['table']['matched'] === 5 && !$view['table']['truncated']
	&& $view['table']['rows'][0] === ['address' => '10.0.0.0/8', 'kind' => 'network']
		&& $view['table']['rows'][1] === ['address' => '192.0.2.1', 'kind' => 'host'], 'The default table differs.');
$pfLog = [];
$view = $diagnostic->read(TableFilter::fromInput(['table' => $constA, 'filter' => '2001:DB8', 'limit' => '1']), $labels);
sd($view['table']['matched'] === 2 && count($view['table']['rows']) === 1 && $view['table']['truncated'] && $view['table']['total'] === 5,
	'Filtering must precede the display limit.');
sd(end($pfFacts->asked) === 'pfTable:' . $constA && $pfLog === [], 'A table is read from the kernel facts, without pfctl.');
sd($diagnostic->read(TableFilter::fromInput(['table' => $constB]), $labels)['table']['rows'] === [], 'An empty table has no rows.');
$empty = new TableDiagnostic(new PfTables(null, new FakePfFacts()));
sd($empty->read(TableFilter::fromInput([]), [])['table'] === null && $empty->read(TableFilter::fromInput([]), [])['tables'] === [], 'No tables is an empty picker, not an error.');
sdThrows(InvalidField::class, static fn() => $diagnostic->read(TableFilter::fromInput(['table' => 'fs20a_ffffffffffffffffffffffff']), []), 'An unlisted table was selected.');
// The two tables rules fill at run time are listed by name (1.2 Diagnostics > Tables); other foreign names are not.
foreach (['sshguard', 'virusprot'] as $runtimeTable) {
	sd(TableFilter::fromInput(['table' => $runtimeTable])->table === $runtimeTable, "A run time table is selectable: $runtimeTable.");
}
foreach ([['table' => 'foreign'], ['table' => 'foreignapp'], ['table' => "$constA\n"], ['table' => 'FS12A_0123456789ABCDEF01234567'], ['table' => '-f'], ['limit' => '1001'],
	['filter' => "x\ty"], ['all' => '1']] as $bad) {
	sdThrows(InvalidArgumentException::class, static fn() => TableFilter::fromInput($bad), 'Accepted an invalid table query: ' . json_encode($bad));
}
$doc = new DOMDocument();
$doc->loadXML('<freesense format="2.0"><aliases><alias><name>Office</name><member>192.0.2.1</member></alias></aliases></freesense>');
sd(TableDiagnostic::labels($doc) === [AliasTables::nativeName('Office') => 'Office'] && TableDiagnostic::labels(new DOMDocument()) === [], 'Alias names label their tables.');
// Writes: constant tables are refused before pfctl changes anything.
$pfLog = [];
$error = sdThrows(DomainException::class, static fn() => $diagnostic->remove($constA, '192.0.2.1'), 'A constant table was changed.');
sd(!array_filter($pfLog, static fn(array $a): bool => in_array('delete', $a, true) || in_array('flush', $a, true)), 'pfctl changed a constant table.');
sdThrows(DomainException::class, static fn() => $diagnostic->empty($constB), 'A constant table was emptied.');
sdThrows(InvalidField::class, static fn() => $diagnostic->remove('fs20a_ffffffffffffffffffffffff', '192.0.2.1'), 'An unlisted table was changed.');
sdThrows(InvalidField::class, static fn() => $diagnostic->remove($loose, '198.51.100.99'), 'A missing address was reported as removed.');
$removed = $diagnostic->remove($loose, '198.51.100.7');
sd($removed === ['table' => $loose, 'entry' => '198.51.100.7', 'remaining' => 1] && $pf['members'][$loose] === ['198.51.100.0/24']
	&& in_array(['/sbin/pfctl', '-t', $loose, '-T', 'delete', '198.51.100.7'], $pfLog, true), 'The entry was not removed with pfctl -T delete.');
$flushed = $diagnostic->empty($loose);
sd($flushed === ['table' => $loose, 'remaining' => 0] && $pf['members'][$loose] === []
	&& in_array(['/sbin/pfctl', '-t', $loose, '-T', 'flush'], $pfLog, true), 'The table was not emptied with pfctl -T flush.');
$stuckFacts = new FakePfFacts();
$stuckFacts->tables = [['name' => $loose, 'anchor' => '', 'flags' => ['persist', 'active']]];
$stuckFacts->tableAddresses[$loose] = [['address' => '198.51.100.7', 'prefix' => 32, 'not' => false]];
$stuck = new TableDiagnostic(new PfTables(static fn(array $argv) => new CommandOutput(0, ''), $stuckFacts));
sdThrows(RuntimeException::class, static fn() => $stuck->remove($loose, '198.51.100.7'), 'A deletion pfctl did not perform was reported as done.');
sdThrows(RuntimeException::class, static fn() => $stuck->empty($loose), 'A flush pfctl did not perform was reported as done.');

// 6. Privileges: one page grant per page, reads and writes independent of the other pages.
$grants = ['system' => ['page-diagnostics-system-activity', ApiPermission::SystemActivity, 'diagnostics.system-activity'],
	'smart' => ['page-diagnostics-smart', ApiPermission::Smart, 'diagnostics.smart'], 'tables' => ['page-diagnostics-tables', ApiPermission::Tables, 'diagnostics.tables']];
foreach ($grants as [$grant, $read, $value]) {
	sd($read->value === $value && $read->permits([$grant], ['diagnostics:read']) && $read->permits([$grant], []) && !$read->permits([$grant], ['routing:read'])
		&& $read->permits([$grant], ['diagnostics:write']) && !$read->permits(['page-diagnostics-routingtables'], [])
			&& !$read->permits(['page-diagnostics-showstates'], ['diagnostics:read'])
		&& !$read->permits(['page-all-not-a-grant'], []), "The $value read grant differs.");
}
foreach ([[ApiPermission::RunSmartTest, 'page-diagnostics-smart', 'diagnostics.smart:write'],
	[ApiPermission::ChangeTables, 'page-diagnostics-tables', 'diagnostics.tables:write']] as [$write, $grant, $value]) {
	sd($write->value === $value && $write->permits([$grant], ['diagnostics:write']) && $write->permits([$grant], []) && !$write->permits([$grant], ['diagnostics:read'])
		&& !$write->permits([$grant], [], true) && !$write->permits([$grant, 'user-config-readonly'], []) && !$write->permits(['page-diagnostics-ping'], [])
		&& !$write->permits(['page-diagnostics-system-activity'], []) && $write->scopeArea() === 'diagnostics', "The $value write grant differs.");
}
sd(!ApiPermission::Smart->permits(['page-diagnostics-tables'], []) && !ApiPermission::Tables->permits(['page-diagnostics-smart'], [])
	&& !ApiPermission::SystemActivity->permits(['page-diagnostics-smart'], []), 'A page grant must not open another diagnostics page.');

// 7. Routes: clean pages, explicit reads and assets, permission map.
foreach (['/diagnostics/system-activity', '/diagnostics/smart', '/diagnostics/tables'] as $page) {
	sd(ManagementRoute::resolve($page) === ManagementRoute::Shell, "Page $page must open the shell.");
	sd(ManagementRoute::resolve('/api/v1' . $page) !== null && ManagementRoute::resolve('/api/v1' . $page . '/other') === null
		&& ManagementRoute::resolve($page . '/x') === null, "Unexpected paths under $page.");
}
foreach ([['/api/v1/diagnostics/system-activity', ManagementRoute::SystemActivity, ApiPermission::SystemActivity],
	['/api/v1/diagnostics/smart', ManagementRoute::Smart, ApiPermission::Smart],
	['/api/v1/diagnostics/tables', ManagementRoute::Tables, ApiPermission::Tables]] as [$path, $route, $permission]) {
	sd(ManagementRoute::resolve($path) === $route && $route->permission() === $permission && $route->method() === 'GET'
		&& $route->publicFile() === null, "The $path read is unregistered.");
}
sd(ManagementRoute::resolve('/assets/diagnostics/system.js') === ManagementRoute::SystemDiagnosticsScript
	&& ManagementRoute::SystemDiagnosticsScript->publicFile() === ['www/assets/diagnostics/system.js', 'text/javascript']
	&& ManagementRoute::resolve('/assets/diagnostics/system.css') === ManagementRoute::SystemDiagnosticsStyles
	&& ManagementRoute::SystemDiagnosticsStyles->publicFile() === ['www/assets/diagnostics/system.css', 'text/css']
	&& ManagementRoute::SystemDiagnosticsScript->permission() === null && ManagementRoute::SystemDiagnosticsStyles->permission() === null,
		'The page assets must be explicit public files.');
$prefix = dirname(__DIR__) . '/src/usr/local';
foreach (['www/assets/diagnostics/system.js', 'www/assets/diagnostics/system.css'] as $file) {
	sd(is_file("$prefix/$file"), "Missing shipped asset $file.");
}

// 8. Registered write commands: paths, one write grant, bounded requests, validated descriptors.
$commands = ManagementRouter::systemCommands();
foreach ([SmartTestForm::START => ['/api/v1/diagnostics/smart/test', ['device', 'type']], SmartTestForm::ABORT => ['/api/v1/diagnostics/smart/abort', ['device']],
	TableChangeForm::REMOVE => ['/api/v1/diagnostics/tables/entry', ['table', 'entry']],
		TableChangeForm::EMPTY => ['/api/v1/diagnostics/tables/empty', ['table']]] as $id => [$path, $names]) {
	$registered = $commands[$id] ?? null;
	sd($registered !== null && $registered->path() === $path && ManagementRoute::resolve($path) === null, "$id is not registered on its own path.");
	$schema = $registered->schema();
	sd($schema['method'] === 'PUT' && $schema['encoding'] === 'json' && $schema['path'] === $path && array_keys($schema['fields']) === $names
		&& $schema['maxRequestBytes'] === FormInput::limits($schema)[0] && str_ends_with($registered->permission()->value, ':write'), "Invalid registration for $id.");
	foreach ($schema['fields'] as $name => $field) {
		sd(is_bool($field['required'] ?? null) && $field['required'] === true, "Declare $id.$name as required.");
		ScalarInput::validateDescriptor($field);
	}
	sd(isset($schema['confirmation']) === in_array($id, [SmartTestForm::ABORT, TableChangeForm::REMOVE, TableChangeForm::EMPTY], true), "Confirmation of $id differs.");
}
$request = static function (string $id, array|string $body, array $server = []) use ($commands) {
	$json = is_string($body) ? $body : json_encode($body, JSON_THROW_ON_ERROR);
	return FormInput::read($server + ['CONTENT_TYPE' => 'application/json', 'CONTENT_LENGTH' => (string)strlen($json)], $commands[$id]->schema(), $json);
};
$refuse = static function (string $id, array|string $body, int $status, string $field = '', array $server = []) use ($request): void {
	try {
		$request($id, $body, $server);
		throw new RuntimeException('An invalid request was accepted: ' . json_encode($body));
	} catch (FormError $error) {
		sd($error->status === $status && ($field === '' || isset($error->fields[$field])), "Expected $status/$field, got {$error->status}: " . json_encode($error->fields));
	}
};
sd($request(SmartTestForm::START, ['device' => 'da0', 'type' => 'long']) === ['device' => 'da0', 'type' => 'long'], 'A valid start request changed.');
foreach ([[['device' => 'da0;x', 'type' => 'long'], 'device'], [['device' => 'da0', 'type' => 'quick'], 'type'], [['device' => 'da0'], 'type'], [['type' => 'long'], 'device'],
	[['device' => 5, 'type' => 'long'], 'device']] as [$body, $field]) {
	$refuse(SmartTestForm::START, $body, 422, $field);
}
$refuse(SmartTestForm::START, ['device' => 'da0', 'type' => 'long', 'extra' => 1], 422);
$refuse(SmartTestForm::ABORT, ['device' => 'da0', 'type' => 'long'], 422);
$refuse(SmartTestForm::START, '[]', 400);
$refuse(SmartTestForm::START, ['device' => 'da0', 'type' => 'long'], 415, '', ['CONTENT_TYPE' => 'text/plain']);
$refuse(SmartTestForm::START, ['device' => 'da0', 'type' => 'long'], 413, '', ['CONTENT_LENGTH' => (string)($commands[SmartTestForm::START]->schema()['maxRequestBytes'] + 1)]);
sd($request(TableChangeForm::REMOVE, ['table' => $loose, 'entry' => '2001:db8::/32']) === ['table' => $loose, 'entry' => '2001:db8::/32'], 'A valid removal request changed.');
// The operator unblocks hosts from the two run time tables; no other foreign table can be changed.
foreach (['sshguard', 'virusprot'] as $runtimeTable) {
	sd($request(TableChangeForm::REMOVE, ['table' => $runtimeTable, 'entry' => '192.0.2.1'])['table'] === $runtimeTable, "Removal from $runtimeTable.");
}
foreach ([[['table' => 'foreign', 'entry' => '192.0.2.1'], 'table'], [['table' => $loose, 'entry' => 'example.org'], 'entry'],
	[['table' => $loose, 'entry' => '192.0.2.1/24'], 'entry'],
	[['table' => $loose, 'entry' => '192.0.2.1 -f'], 'entry'], [['table' => $loose], 'entry']] as [$body, $field]) {
	$refuse(TableChangeForm::REMOVE, $body, 422, $field);
}
$refuse(TableChangeForm::EMPTY, ['table' => $loose, 'entry' => '192.0.2.1'], 422);
sd($request(TableChangeForm::EMPTY, ['table' => $loose]) === ['table' => $loose], 'A valid empty request changed.');

// 9. Real router: reads authorize before any native command runs, then validate the query; writes recheck the grant first.
$directory = sys_get_temp_dir() . '/fs-system-diag-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
try {
	$store = new ConfigurationStore($directory);
	$secret = str_repeat('N', 43);
	$configuration = static fn(string $grant, string $scope): string => '<freesense format="2.0"><system><user><name>tester</name>'
		. '<priv>page-system-restapi-keys</priv><priv>' . $grant . '</priv></user></system><restapi><enable/>'
		. '<apitoken><username>tester</username><id>000000000001</id><scopes>' . $scope . '</scopes><hash>' . hash('sha256', $secret) . '</hash></apitoken></restapi>'
		. '<aliases><alias><name>Office</name><member>192.0.2.1</member></alias></aliases></freesense>';
	$ran = [];
	$topCommand = static function (array $argv, ?int $max = null) use (&$ran, $fixture): CommandOutput {
		$ran[] = $argv;
		return new CommandOutput(0, $fixture('top-busy.txt'));
	};
	$readers = new DiagnosticReaders(new ProcessActivity($topCommand),
		new SmartDiagnostic(static function (array $argv, ?int $max = null) use (&$ran, $command): CommandOutput { $ran[] = $argv;
			return $command($argv, $max); }, static fn(): bool => true, $diskFacts),
		new TableDiagnostic(new PfTables(static function (array $argv, ?int $max = null) use (&$ran, $pfctl): CommandOutput { $ran[] = $argv; return $pfctl($argv, $max); }, $pfFacts)));
	$router = new ManagementRouter($prefix, $directory, '', '', 0, diagnosticReaders: $readers);
	$call = static fn(string $uri, string $method = 'GET'): array => $router->dispatch(['HTTP_HOST' => '127.0.0.1:8080', 'SERVER_PORT' => 8080, 'REMOTE_ADDR' => '127.0.0.1',
		'REQUEST_METHOD' => $method, 'REQUEST_URI' => $uri, 'HTTP_AUTHORIZATION' => 'Bearer fsk_000000000001_' . $secret])->packet();
	$pf['members'][$loose] = ['198.51.100.7', '198.51.100.0/24'];
	$office = AliasTables::nativeName('Office');
	$pf['tables'][] = "c-a-r--	$office";
	$pf['members'][$office] = ['192.0.2.1'];
	$syncPf();
	$reads = ['/api/v1/diagnostics/system-activity' => ['page-diagnostics-system-activity', '?limit=2&busy=yes'],
		'/api/v1/diagnostics/smart' => ['page-diagnostics-smart', '?device=da0&view=logs&type=selftest'],
		'/api/v1/diagnostics/tables' => ['page-diagnostics-tables', '?table=' . $constA . '&filter=192']];
	foreach ($reads as $path => [$grant, $query]) {
		$store->save($configuration('page-diagnostics-routingtables', 'diagnostics:read'));
		$ran = [];
		sd($call($path . '?bogus=1&limit=zzz')['status'] === 403 && $call($path)['status'] === 403 && $ran === [], "$path ran a command for a credential with another page grant.");
		$store->save($configuration($grant, 'routing:read'));
		sd($call($path . $query)['status'] === 403 && $ran === [], "$path accepted another scope.");
		$store->save($configuration($grant, 'diagnostics:read'));
		$ran = [];
		foreach (['?bogus=1', '?limit=1&limit=2', '?a[]=1', '?%'] as $bad) {
			sd($call($path . $bad)['status'] === 400 && $ran === [], "$path: malformed query $bad ran a command.");
		}
		$ok = $call($path . $query);
		// The table read comes from the kernel facts and runs no command; the others run their utility.
		sd($ok['status'] === 200 && ($ran !== [] || str_ends_with($path, '/tables')) && isset($ok['body']['data']), "$path did not answer an authorized read.");
		sd($call($path, 'PUT')['status'] === 405 && $call($path, 'POST')['status'] === 405, "$path accepted a write method.");
	}
	$store->save($configuration('page-diagnostics-system-activity', 'diagnostics:read'));
	$data = $call('/api/v1/diagnostics/system-activity?limit=2&busy=yes')['body']['data'];
	sd(count($data['rows']) === 2 && $data['matched'] === 3 && $data['truncated'] && $data['summary']['threads'] === 412, 'The activity read differs.');
	foreach (['?busy=maybe', '?limit=1000', '?filter=' . str_repeat('x', 101)] as $bad) {
		$answer = $call('/api/v1/diagnostics/system-activity' . $bad);
		sd($answer['status'] === 422 && $answer['body']['error']['code'] === 'invalid_fields', "Accepted activity query $bad.");
	}
	$store->save($configuration('page-diagnostics-smart', 'diagnostics:read'));
	$ran = [];
	$answer = $call('/api/v1/diagnostics/smart?device=sdz9');
	sd($answer['status'] === 422 && isset($answer['body']['error']['fields']->device)
		&& !array_filter($ran, static fn(array $a): bool => ($a[4] ?? '') === SmartDiagnostic::SMARTCTL),
		'An unlisted drive must be a device field error with no smartctl run.');
	$answer = $call('/api/v1/diagnostics/smart?view=logs&type=x');
	sd($answer['status'] === 422 && isset($answer['body']['error']['fields']->type), 'A type of another view must be a type field error.');
	$data = $call('/api/v1/diagnostics/smart?device=da0&type=H')['body']['data'];
	sd($data['result']['summary']['health'] === 'passed' && $data['result']['title'] === 'Device Health of da0', 'The S.M.A.R.T. read differs.');
	$store->save($configuration('page-diagnostics-tables', 'diagnostics:read'));
	$answer = $call('/api/v1/diagnostics/tables?table=sshguard');
	sd($answer['status'] === 422 && isset($answer['body']['error']['fields']->table), 'A table outside FreeSense ownership must be a field error.');
	$answer = $call('/api/v1/diagnostics/tables?table=fs20a_ffffffffffffffffffffffff');
	sd($answer['status'] === 422 && isset($answer['body']['error']['fields']->table), 'An unlisted table must be a field error.');
	$data = $call('/api/v1/diagnostics/tables?table=' . $constA . '&filter=192')['body']['data'];
	sd($data['table']['matched'] === 2 && $data['tables'][0] === ['name' => $office, 'label' => 'Office', 'kind' => 'alias', 'constant' => true, 'refresh' => null]
		&& $data['ignored'] === 1, 'The table read differs.');
	$data = $call('/api/v1/diagnostics/tables')['body']['data'];
	sd(!str_contains(json_encode($data), 'foreignapp'), 'A table outside FreeSense ownership was named.');
	// A reader that fails answers 503 without native detail.
	$broken = new ManagementRouter($prefix, $directory, '', '', 0,
		diagnosticReaders: new DiagnosticReaders(new ProcessActivity(static fn() => throw new RuntimeException('private /etc/secret')),
		new SmartDiagnostic(static fn() => throw new RuntimeException('private'), static fn(): bool => true, $diskFacts), new TableDiagnostic(new PfTables(null, $failingPf))));
	$callBroken = static fn(string $uri): array => $broken->dispatch(['HTTP_HOST' => '127.0.0.1:8080', 'SERVER_PORT' => 8080, 'REMOTE_ADDR' => '127.0.0.1',
		'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => $uri, 'HTTP_AUTHORIZATION' => 'Bearer fsk_000000000001_' . $secret])->packet();
	$answer = $callBroken('/api/v1/diagnostics/tables');
	sd($answer['status'] === 503 && $answer['body']['error']['code'] === 'tables_unavailable' && !str_contains(json_encode($answer), 'private'),
		'A failed table read leaked detail or was not 503.');
	$store->save($configuration('page-diagnostics-smart', 'diagnostics:read'));
	sd($callBroken('/api/v1/diagnostics/smart')['status'] === 503, 'A failed drive list must be 503.');
	$store->save($configuration('page-diagnostics-system-activity', 'diagnostics:read'));
	$answer = $callBroken('/api/v1/diagnostics/system-activity');
	sd($answer['status'] === 503 && !str_contains(json_encode($answer), 'secret'), 'A failed top leaked detail.');

	// Descriptors for the browser: reads for the page grant, operations only with the write grant.
	$forms = static function (string $grant, string $scope) use ($store, $configuration, $call): array {
		$store->save($configuration($grant, $scope));
		return $call('/api/v1/forms')['body']['data'];
	};
	$data = $forms('page-diagnostics-smart', 'diagnostics:read');
	sd(array_keys($data['reads']) === ['smart'] && $data['reads']['smart']['path'] === '/api/v1/diagnostics/smart'
		&& !isset($data['operations']->startSmartTest), 'The read-only key sees only the read.');
	$data = $forms('page-diagnostics-smart', 'diagnostics:write');
	sd(isset($data['operations']->startSmartTest) && isset($data['operations']->abortSmartTests) && !isset($data['operations']->emptyTable)
		&& !isset($data['operations']->removeTableEntry), 'A write scope exposes the smart operations only.');
	$data = $forms('page-diagnostics-tables', 'diagnostics:read');
	sd(isset($data['reads']['tables']['rowLimits']) && !isset($data['operations']->removeTableEntry), 'The tables read descriptor differs.');
	$data = $forms('page-diagnostics-system-activity', 'diagnostics:read');
	sd($data['reads']['systemActivity']['rowLimits']['allLimit'] === 999 && array_keys($data['reads']) === ['systemActivity'], 'The activity descriptor differs.');

	// Writes recheck the grant under the configuration lock before any native command runs.
	$store->save($configuration('page-diagnostics-smart', 'diagnostics:write'));
	$ran = [];
	$deny = static fn(DOMDocument $doc) => throw new FormError(403, 'forbidden', 'Denied fixture command.');
	$allow = static fn(DOMDocument $doc): bool => true;
	foreach ([[new SmartTestForm(false, $readers->smart), ['device' => 'da0', 'type' => 'short']], [new SmartTestForm(true, $readers->smart), ['device' => 'da0']],
		[new TableChangeForm(false, $readers->tables), ['table' => $loose, 'entry' => '198.51.100.7']],
			[new TableChangeForm(true, $readers->tables), ['table' => $loose]]] as [$form, $values]) {
		sdThrows(FormError::class, static fn() => $form->execute($store, $values, $deny), 'A withdrawn grant still ran the command.');
		sd($ran === [], 'A native command ran before the grant was checked.');
	}
	$result = (new SmartTestForm(false, $readers->smart))->execute($store, ['device' => 'da0', 'type' => 'short'], $allow);
	sd($result['title'] === 'Short Test on da0' && end($ran)[5] === '-t', 'The self-test result differs.');
	$result = (new SmartTestForm(true, $readers->smart))->execute($store, ['device' => 'da0'], $allow);
	sd($result['title'] === 'Abort tests on da0', 'The abort result differs.');
	$error = sdThrows(FormError::class, static fn() => (new SmartTestForm(false, $readers->smart))
		->execute($store, ['device' => 'zz9', 'type' => 'short'], $allow), 'An unlisted drive was tested.');
	sd($error->status === 422 && isset($error->fields['device']), 'The unlisted drive must be a device field error.');
	$error = sdThrows(FormError::class, static fn() => (new SmartTestForm(false,
		new SmartDiagnostic($command, static fn(): bool => false, $diskFacts)))->execute($store, ['device' => 'da0', 'type' => 'short'], $allow),
		'A test started without smartctl.');
	sd($error->status === 503 && $error->reason === 'smart_unavailable' && !str_contains($error->getMessage(), '/usr'), 'A missing smartctl must be a public 503.');
	$result = (new TableChangeForm(false, $readers->tables))->execute($store, ['table' => $loose, 'entry' => '198.51.100.7'], $allow);
	sd($result['remaining'] === 1, 'The removal result differs.');
	$error = sdThrows(FormError::class, static fn() => (new TableChangeForm(false, $readers->tables))
		->execute($store, ['table' => $constA, 'entry' => '192.0.2.1'], $allow), 'A constant table was changed.');
	sd($error->status === 409 && $error->reason === 'table_constant' && str_contains($pf['members'][$constA][1], '192.0.2.1'),
		'A constant table must be refused with 409 and stay unchanged.');
	$error = sdThrows(FormError::class, static fn() => (new TableChangeForm(false, $readers->tables))
		->execute($store, ['table' => $loose, 'entry' => '203.0.113.1'], $allow), 'A missing address was removed.');
	sd($error->status === 422 && isset($error->fields['entry']), 'A missing address must be an entry field error.');
	$error = sdThrows(FormError::class, static fn() => (new TableChangeForm(true, new TableDiagnostic(new PfTables(null, $failingPf))))
		->execute($store, ['table' => $loose], $allow), 'A broken packet filter emptied a table.');
	sd($error->status === 503 && !str_contains($error->getMessage(), 'private'), 'A failed table change leaked detail.');
	(new TableChangeForm(true, $readers->tables))->execute($store, ['table' => $loose], $allow);
	sd($pf['members'][$loose] === [], 'The table was not emptied.');
} finally {
	foreach (glob("$directory/*") ?: [] as $file) {
		@unlink($file);
	}
	@rmdir($directory);
}

echo "System Activity, S.M.A.R.T. Status and Tables checks passed.\n";
