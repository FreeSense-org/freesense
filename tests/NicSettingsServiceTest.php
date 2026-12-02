<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Nic\{AdapterSettings, EffectiveSettings, NicApplier, NicBootFile, NicInventory, NicLink, NicProfile, NicSettingsService, NicTuningDetector};
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/FakeSystemFacts.php';
require __DIR__ . '/NicFakeKernel.php';

$checks = 0;
function verify(bool $result, string $message): void {
	global $checks;
	$checks++;
	if (!$result) {
		throw new RuntimeException($message);
	}
}

const EM0 = 'nic_00_0c_29_aa_bb_01';
const IX0 = 'nic_a0_36_9f_00_00_02';
const VT1 = 'nic_52_54_00_12_34_56';
const EP0 = 'nic_02_aa_bb_cc_dd_0a';
const CONFIG = '<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><descr>LAN</descr></lan>'
	. '<wan><enable/><if>vtnet1</if></wan></interfaces><system/></freesense>';

function environment(string $xml = CONFIG): array {
	$root = sys_get_temp_dir() . '/nic-' . bin2hex(random_bytes(4));
	mkdir($root . '/cfg', 0700, true);
	mkdir($root . '/boot', 0755, true);
	file_put_contents($root . '/cfg/config.xml', $xml);
	$kernel = new NicFakeKernel();
	$inventory = new NicInventory(str_replace('|epair', '', NicInventory::VIRTUAL), $kernel->facts());
	$boot = new NicBootFile($root . '/boot/loader.conf.d/freesense-nic.conf');
	$applier = new NicApplier($inventory, $kernel->run(), $boot);
	$store = new ConfigurationStore($root . '/cfg');
	return ['root' => $root, 'kernel' => $kernel, 'boot' => $boot, 'store' => $store,
		'service' => new NicSettingsService($store, $inventory, $applier), 'inventory' => $inventory, 'applier' => $applier,
		'config' => static fn(): string => file_get_contents($root . '/cfg/config.xml')];
}

function input(array $env, string $id, array $over = []): array {
	$detail = $env['service']->adapter($id);
	return array_replace_recursive(['revision' => $detail['revision'], 'settings' => array_fill_keys(['checksum', 'tso', 'lro', 'vlan', 'wol', 'ipsec'], 'inherit'),
		'mtu' => '', 'tuning' => []], $over);
}

function sorted(array $list): array {
	sort($list);
	return $list;
}

function thrown(Closure $fn): ?Throwable {
	try {
		$fn();
	} catch (Throwable $error) {
		return $error;
	}
	return null;
}

function commands(array $writes): array {
	return array_map(static fn(array $argv): string => implode(' ', array_slice($argv, 1)), $writes);
}

/* ---- projection of recorded interface facts ---- */
$all = [];
foreach (json_decode(file_get_contents(__DIR__ . '/fixtures/nic/interfaces.json'), true, 8, JSON_THROW_ON_ERROR) as $fact) {
	$all[$fact['name']] = NicLink::fromFact($fact);
}
verify(array_keys($all) === ['lo0', 'em0', 'ix0', 'vtnet1', 'epair0a', 'em0.10', 'pflog0'], 'interfaces in order');
$em = $all['em0'];
verify($em->mtu === 1500 && $em->mac === '00:0c:29:aa:bb:01' && $em->up && $em->media === '1000baseT <full-duplex>', 'em0 link');
verify(in_array('tso4', $em->reportedFlags(), true) && !in_array('tso4', $em->enabledFlags(), true) && in_array('lro', $em->enabledFlags(), true), 'em0 flags');
verify($em->adapterCapabilities()->jumbo() && !$em->adapterCapabilities()->supports(FreeSense\Network\Nic\OffloadSetting::Wol), 'em0 capabilities');
verify($all['ix0']->adapterCapabilities()->supports(FreeSense\Network\Nic\OffloadSetting::Wol) && !$all['ix0']->up, 'ix0 capabilities and link');
$nodes = NicTuningDetector::parseSysctl('dev.x.0', ['dev.x.0.a' => "1\ncontinued", 'dev.x.0.b' => 2, 'dev.x.0.c' => [0, 0, 3], 'dev.x.00.d' => 4, 'dev.x.0' => 5]);
verify($nodes === ['a' => "1\ncontinued", 'b' => '2', 'c' => '0,0,3'], 'sysctl tree values as text, other prefixes left out');
verify(NicTuningDetector::detect('vmx0', NicTuningDetector::parseSysctl('dev.vmx.0',
	['dev.vmx.0.iflib.override_nrxds' => [0, 0, 0], 'dev.vmx.0.iflib.override_ntxds' => 1024]))->tuning->controls
	=== ['txds' => '1024'], 'a per-ring list from the tree is not a single control value');
verify(NicTuningDetector::parsePnp('vendor=0x00001af4 device=0x00001041') === ['vendor' => '1af4', 'device' => '1041'], 'virtio ids');
verify(NicTuningDetector::split('em0.10') === null && NicTuningDetector::split('ix10') === ['driver' => 'ix', 'unit' => '10'], 'split');

/* ---- listing and detail ---- */
$env = environment();
$list = $env['service']->inventory();
verify(array_column($list['adapters'], 'device') === ['em0', 'epair0a', 'ix0', 'vtnet1'], 'physical adapters sorted naturally');
verify($list['profile'] === 'firewall' && preg_match('/^[0-9a-f]{64}$/D', $list['revision']) === 1, 'listing profile and revision');
$rows = array_column($list['adapters'], null, 'device');
$e = $rows['em0'];
verify($e['id'] === EM0 && $e['assignment'] === 'LAN' && $e['assigned'] && $e['mac'] === '00:0c:29:aa:bb:01', 'em0 identity');
verify($e['hardware'] === 'Intel(R) Legacy PRO/1000 MT 82545EM (Copper)' && $e['driver'] === 'em', 'em0 hardware');
verify($e['link'] === ['state' => 'up', 'media' => '1000baseT <full-duplex>'] && $e['mtu'] === 1500 && !$e['mtuCustom'] && !$e['tuned'], 'em0 link row');
verify($e['offloads'] === [
	'checksum' => ['supported' => true, 'on' => true, 'custom' => false], 'tso' => ['supported' => true, 'on' => false, 'custom' => false],
	'lro' => ['supported' => true, 'on' => true, 'custom' => false], 'vlan' => ['supported' => true, 'on' => true, 'custom' => false],
], 'em0 offload chips, no ipsec');
verify($rows['ix0']['offloads']['ipsec'] === ['supported' => true, 'on' => false, 'custom' => false] && $rows['ix0']['link']['state'] === 'down', 'ix0 ipsec and link');
verify(!$rows['epair0a']['assigned'] && $rows['epair0a']['assignment'] === 'Unassigned' && $rows['vtnet1']['assignment'] === 'WAN', 'assignments');
verify(!$rows['epair0a']['offloads']['tso']['supported'] && !isset($rows['epair0a']['offloads']['ipsec']), 'epair has no TSO');

$d = $env['service']->adapter(EM0);
verify($env['service']->adapter('em0')['id'] === EM0, 'lookup by device name');
verify($d['settings'] === array_fill_keys(['checksum', 'tso', 'lro', 'vlan', 'wol', 'ipsec'], 'inherit') && $d['mtuSaved'] === null && $d['jumbo'], 'detail settings');
verify($d['profileDefaults'] === ['checksum' => 'on', 'tso' => 'off', 'lro' => 'off', 'vlan' => 'on', 'wol' => 'off', 'ipsec' => 'off'], 'profile defaults');
verify($d['supportedSettings'] === ['checksum', 'tso', 'lro', 'vlan'], 'supported settings');
verify(array_keys($d['tuning']['controls']) === ['fc', 'aim', 'tx_abdicate', 'queues', 'rxds', 'txds'], 'em0 controls from its own OIDs');
verify(array_keys($d['tuning']['controls']['aim']['choices']) === [0, 1, 2] && $d['tuning']['controls']['aim']['apply'] === 'live',
	'em0 interrupt moderation is live and has the low-latency mode');
$ring = NicTuningDetector::detect('vmx0', ['iflib.override_nrxds' => '0,0,0', 'iflib.override_ntxds' => '1024', 'iflib.override_nrxqs' => '0'])->tuning;
verify(!isset($ring->controls['rxds']) && $ring->controls['txds'] === '1024', 'a per-ring descriptor list is not offered');
$fc = $d['tuning']['controls']['fc'];
verify($fc['apply'] === 'live' && $fc['type'] === 'choice' && $fc['current'] === '3' && $fc['saved'] === '' && count($fc['choices']) === 4, 'fc control');
verify($d['tuning']['controls']['queues'] === ['label' => 'Queues', 'type' => 'count', 'apply' => 'boot', 'current' => '0', 'saved' => '',
	'help' => $d['tuning']['controls']['queues']['help'], 'min' => 1, 'max' => 4], 'queues control');
verify($d['tuning']['pci'] === '8086:100f' && $d['tuning']['cpuCount'] === 4 && $d['tuning']['rxqs'] === 1 && $d['tuning']['queueCpus'] === [0], 'queue layout and pci');
verify($d['counters'] === ['tx_ring_drops' => 0, 'tx_no_descriptors' => 0, 'dropped' => 0, 'rx_overruns' => 1, 'rx_missed' => 2], 'counters');
verify($d['differences'] === [['setting' => 'fc', 'current' => '3', 'recommended' => '0'], ['setting' => 'tx_abdicate', 'current' => '0', 'recommended' => '1']], 'differences');
verify($d['hints'] === [], 'em0 has no hints');
verify(str_contains($env['service']->adapter(VT1)['hints'][0], 'ALTQ'), 'vtnet hint');
verify(array_keys($env['service']->adapter(IX0)['tuning']['controls']) === ['fc', 'aim', 'tx_abdicate', 'queues', 'rxds', 'txds'], 'ix0 controls');
verify(array_keys($env['service']->adapter(IX0)['tuning']['controls']['aim']['choices']) === [0, 1], 'aim choices on ix');
verify($env['service']->adapter(IX0)['counters']['tx_ring_drops'] === 7 && $env['service']->adapter(IX0)['tuning']['queueCpus'] === [0, 1], 'ix0 queue sums');
verify(thrown(fn() => $env['service']->adapter('nic_unknown'))?->getMessage() === 'Unknown network adapter.', 'unknown adapter');
$p = $env['service']->profile();
verify($p['profile'] === 'firewall' && $p['revision'] === $list['revision'] && count($p['profiles']) === 4 && !$p['hnAltq'] && !$p['checksumDefaultOff'], 'profile read');
verify($p['profiles'][1]['id'] === 'throughput' && $p['profiles'][1]['offloads'] === ['checksum' => 'on', 'tso' => 'on', 'lro' => 'on', 'vlan' => 'on'], 'profile offloads');
verify($env['kernel']->writes() === [], 'reads never write');

/* ---- saving: offload order and read-back ---- */
$before = $env['config']();
$r = $env['service']->saveAdapter(EM0, input($env, EM0));
verify(commands($env['kernel']->writes()) === ['em0 -lro', 'em0 -vlanhwtso'], 'firewall profile turns LRO and VLAN TSO off: ' . json_encode(commands($env['kernel']->writes())));
verify($r['reboot'] === false && $r['message'] === 'Settings for em0 were saved and applied.' && $r['revision'] === $env['service']->adapter(EM0)['revision'], 'save result');
verify(!in_array('LRO', $env['kernel']->enabled('em0'), true) && $env['config']() !== $before, 'LRO is off and config committed');
verify(str_contains($env['config'](), '<nicsettings>') && str_contains($env['config'](),
	'<' . EM0 . '><mac>00:0c:29:aa:bb:01</mac><device>em0</device><driver>em</driver><checksum>inherit</checksum>'),
	'identity stored as the pinned code');
$env['kernel']->log = [];
$env['service']->saveAdapter(EM0, input($env, EM0, ['settings' => ['tso' => 'on', 'lro' => 'on']]));
verify(commands($env['kernel']->writes()) === ['em0 tso4', 'em0 vlanhwtso', 'em0 lro'],
	'enable order is checksum, TSO, then LRO: ' . json_encode(commands($env['kernel']->writes())));
verify(!in_array('tso6', array_merge(...$env['kernel']->writes()), true) && !in_array('wol_magic', array_merge(...$env['kernel']->writes()), true),
	'unsupported flags are never issued');
verify($env['service']->adapter(EM0)['settings']['tso'] === 'on'
	&& $env['service']->inventory()['adapters'][0]['offloads']['tso'] === ['supported' => true, 'on' => true, 'custom' => true],
	'saved setting shown with the dot');
$env['kernel']->log = [];
$env['service']->saveAdapter(EM0, input($env, EM0, ['settings' => ['tso' => 'off', 'lro' => 'on']]));
verify(commands($env['kernel']->writes()) === ['em0 -tso4', 'em0 -vlanhwtso', 'em0 lro'],
	'disable TSO then LRO again because TSO off cleared it: ' . json_encode(commands($env['kernel']->writes())));
verify(in_array('LRO', $env['kernel']->enabled('em0'), true) && !in_array('TSO4', $env['kernel']->enabled('em0'), true), 'final flags match');
$env['kernel']->log = [];
$env['service']->saveAdapter(EM0, input($env, EM0, ['settings' => ['tso' => 'off', 'lro' => 'on']]));
verify($env['kernel']->writes() === [], 'saving the same state issues no commands');

$env = environment();
$env['service']->saveAdapter(VT1, input($env, VT1));
verify(commands($env['kernel']->writes()) === ['vtnet1 -lro', 'vtnet1 -tso4', 'vtnet1 -tso6', 'vtnet1 -txcsum', 'vtnet1 -rxcsum'],
	'VirtIO keeps checksum off: ' . json_encode(commands($env['kernel']->writes())));
$env['kernel']->log = [];
$env['service']->saveAdapter(VT1, input($env, VT1, ['settings' => ['checksum' => 'on', 'tso' => 'on']]));
verify(commands($env['kernel']->writes()) === ['vtnet1 txcsum', 'vtnet1 rxcsum', 'vtnet1 tso4', 'vtnet1 tso6'], 'explicit checksum on enables checksum before TSO');

/* ---- MTU, live tuning and the boot drop-in ---- */
$env = environment();
$bootPath = $env['boot']->path();
$r = $env['service']->saveAdapter(EM0, input($env, EM0, ['mtu' => '9000', 'tuning' => ['fc' => '0', 'tx_abdicate' => '1', 'queues' => '2']]));
$writes = commands($env['kernel']->writes());
verify($writes[0] === 'em0 mtu 9000' && in_array('dev.em.0.fc=0', $writes, true) && in_array('dev.em.0.iflib.tx_abdicate=1', $writes, true),
	'MTU first, then live sysctls: ' . json_encode($writes));
verify(!in_array('dev.em.0.iflib.override_nrxqs=2', $writes, true), 'boot tunables are not written live');
verify($env['kernel']->interfaces['em0']['mtu'] === 9000 && $env['kernel']->sysctl['dev.em.0.fc'] === '0', 'native values applied');
verify($r['reboot'] === true && str_ends_with($r['message'], 'Queue and descriptor changes take effect after a reboot.'), 'queues need a reboot');
$expected = "# Managed by FreeSense (Interfaces > NIC Settings). Changes are overwritten.\n"
	. "dev.em.0.iflib.override_nrxqs=\"2\"\ndev.em.0.iflib.override_ntxqs=\"2\"\n";
verify(file_get_contents($bootPath) === $expected, 'boot drop-in content');
verify(scandir(dirname($bootPath)) === ['.', '..', 'freesense-nic.conf'], 'no staging files left');
$d = $env['service']->adapter(EM0);
verify($d['mtuSaved'] === 9000 && $d['mtu'] === 9000 && $d['mtuCustom'] && $d['tuned'] && $d['tuning']['controls']['fc']['saved'] === '0'
	&& $d['tuning']['controls']['queues']['saved'] === '2', 'detail shows the saved values');
verify(str_contains($env['config'](), '<mtu>9000</mtu><tuning><fc>0</fc><tx_abdicate>1</tx_abdicate><queues>2</queues></tuning>'), 'tuning stored');
$r = $env['service']->saveAdapter(EM0, input($env, EM0, ['mtu' => '9000', 'tuning' => ['fc' => '0', 'tx_abdicate' => '1']]));
verify($r['reboot'] === true && !file_exists($bootPath), 'clearing queues removes the drop-in and needs a reboot');
$r = $env['service']->saveAdapter(EM0, input($env, EM0, ['tuning' => ['fc' => '0']]));
verify($r['reboot'] === false && $env['kernel']->interfaces['em0']['mtu'] === 9000, 'clearing the MTU leaves the running MTU alone');

$boot = new NicBootFile(sys_get_temp_dir() . '/nicboot-' . bin2hex(random_bytes(4)) . '/loader.conf.d/freesense-nic.conf');
$lines = NicBootFile::lines(['ix0' => ['queues' => '2', 'rxds' => '1024', 'fc' => '0'], 'em0.10' => ['queues' => '3'], 'bad' => ['queues' => '1']], true);
verify($lines === ['dev.ix.0.iflib.override_nrxqs="2"', 'dev.ix.0.iflib.override_ntxqs="2"', 'dev.ix.0.iflib.override_nrxds="1024"',
	'hw.hn.vf_transparent="0"', 'hw.hn.use_if_start="1"', 'hw.vtnet.altq_disable="0"'], 'loader lines skip invalid devices, add ALTQ');
verify(NicBootFile::lines([], false) === [] && NicBootFile::render([]) === '' && NicBootFile::lines(['ix0' => ['queues' => '12; rm']], false) === [],
	'no lines for nothing or bad values');
$boot->write("old\n");
$boot->write(NicBootFile::render($lines));
verify($boot->read() === NicBootFile::render($lines) && scandir(dirname($boot->path())) === ['.', '..', 'freesense-nic.conf'], 'atomic replacement leaves one file');
$boot->restore("old\n");
verify($boot->read() === "old\n", 'restore puts the old contents back');
$boot->restore(null);
verify($boot->read() === null, 'restore of nothing removes the file');
verify(thrown(fn() => new NicBootFile('relative.conf')) instanceof RuntimeException, 'absolute path required');

/* ---- stale revisions ---- */
$env = environment();
$first = input($env, EM0);
$other = input($env, IX0);
$env['service']->saveAdapter(EM0, $first);
$snapshot = $env['config']();
$kernelLog = count($env['kernel']->log);
foreach ([fn() => $env['service']->saveAdapter(EM0, $first), fn() => $env['service']->saveAdapter(IX0, $other),
	fn() => $env['service']->applyRecommended(EM0, $first['revision']),
		fn() => $env['service']->saveProfile(['revision' => $first['revision'], 'profile' => 'capture', 'checksumDefaultOff' => false,
		'hnAltq' => false])] as $i => $stale) {
	$error = thrown($stale);
	verify($error instanceof DomainException && !$error instanceof InvalidField && $error->getMessage() === 'NIC settings changed. Reload before saving.', "stale write $i refused");
}
verify($env['config']() === $snapshot, 'stale writes leave the configuration untouched');
verify(array_filter(array_slice($env['kernel']->log, $kernelLog),
	static fn(array $a): bool => !in_array($a[1], ['-a', '-m', '-ei', '-n'], true)) === [], 'stale writes touch nothing native');

/* ---- field errors ---- */
$env = environment();
$snapshot = $env['config']();
$cases = [
	['mtu', ['mtu' => '100']], ['mtu', ['mtu' => '70000']], ['mtu', ['mtu' => 'abc']],
	['settings.wol', ['settings' => ['wol' => 'on']]], ['settings.tso', ['settings' => ['tso' => 'maybe']]],
	['tuning.rxds', ['tuning' => ['rxds' => '100']]], ['tuning.aim', ['tuning' => ['aim' => '3']]],
		['tuning.queues', ['tuning' => ['queues' => '9']]], ['tuning.fc', ['tuning' => ['fc' => '7']]],
	['tuning.bogus', ['tuning' => ['bogus' => '1']]], ['foo', ['foo' => 'x']],
];
foreach ($cases as [$field, $over]) {
	$error = thrown(fn() => $env['service']->saveAdapter(EM0, input($env, EM0, $over)));
	verify($error instanceof InvalidField && $error->field === $field, "field error {$field}: " . ($error instanceof InvalidField ? $error->field : get_debug_type($error)));
}
$error = thrown(fn() => $env['service']->saveAdapter(EP0, input($env, EP0, ['mtu' => '9000'])));
verify($error instanceof InvalidField && $error->field === 'mtu' && str_contains($error->getMessage(), 'jumbo'), 'jumbo needs the capability');
$error = thrown(fn() => $env['service']->saveAdapter(EM0, input($env, EM0, ['mtu' => '100', 'settings' => ['wol' => 'on']])));
verify($error->field === 'settings.wol' && str_contains($error->getMessage(), 'mtu: The MTU must be between 576 and 16384.'),
	'first error is reported, the rest stay in the message');
$bad = input($env, EM0);
unset($bad['revision']);
verify(thrown(fn() => $env['service']->saveAdapter(EM0, $bad))?->field === 'revision', 'revision required');
$error = thrown(fn() => $env['service']->saveAdapter(EM0, ['revision' => 'nothex'] + $bad));
verify($error instanceof InvalidField && $error->field === 'revision', 'revision shape');
verify($env['config']() === $snapshot && $env['kernel']->writes() === [], 'invalid input changes nothing');

/* ---- failed apply: config, flags, MTU, live values and drop-in are restored ---- */
$flagsOf = static fn(array $env): array => array_map(static fn(string $d): array => sorted($env['kernel']->enabled($d)), ['em0', 'ix0', 'vtnet1']);
$cases = [
	'flag command fails' => [fn(array $a): bool => $a === ['/sbin/ifconfig', 'em0', 'tso4'], ['settings' => ['tso' => 'on']]],
	'sysctl fails' => [fn(array $a): bool => ($a[1] ?? '') === 'dev.em.0.fc=0', ['tuning' => ['fc' => '0']]],
	'mtu fails' => [fn(array $a): bool => ($a[2] ?? '') === 'mtu', []],
];
foreach ($cases as $name => [$fail, $over]) {
	$env = environment();
	$env['boot']->write("previous\n");
	$original = $env['config']();
	$flags = $flagsOf($env);
	$kernel = $env['kernel'];
	$over = array_replace_recursive(['mtu' => '9000', 'tuning' => ['fc' => '0', 'queues' => '2']], $over);
	$request = input($env, EM0, $over);
	$kernel->failWhen = $fail;
	$error = thrown(fn() => $env['service']->saveAdapter(EM0, $request));
	verify($error instanceof RuntimeException && !$error instanceof InvalidField && str_contains($error->getMessage(), 'previous settings were restored'), "{$name}: refused");
	$kernel->failWhen = null;
	verify($env['config']() === $original, "{$name}: configuration restored");
	verify($flagsOf($env) === $flags && $kernel->interfaces['em0']['mtu'] === 1500 && $kernel->sysctl['dev.em.0.fc'] === '3', "{$name}: flags, MTU and live value restored");
	verify($env['boot']->read() === "previous\n", "{$name}: boot drop-in restored");
}

$env = environment();
$original = $env['config']();
$flags = $flagsOf($env);
$env['kernel']->stubborn = ['tso4'];
$error = thrown(fn() => $env['service']->saveAdapter(EM0, input($env, EM0, ['settings' => ['tso' => 'on'], 'mtu' => '1400'])));
verify($error instanceof RuntimeException && str_contains($error->getMessage(), 'did not accept tso4 on'), 'a flag the adapter silently ignores fails the read-back');
verify($env['config']() === $original && $flagsOf($env) === $flags && $env['kernel']->interfaces['em0']['mtu'] === 1500, 'silent ignore restored');

$env = environment();
$original = $env['config']();
$flags = $flagsOf($env);
$kernel = $env['kernel'];
$moved = false;
$kernel->afterChange = static function (array $argv) use ($env, &$moved): void {
	if (!$moved && $argv[1] === 'em0' && $argv[2] === '-vlanhwtso') {
		rename($env['root'] . '/cfg', $env['root'] . '/cfg-away');
		$moved = true;
	}
};
set_error_handler(static fn(int $no, string $msg): bool => $no === E_NOTICE || $no === E_WARNING);
$error = thrown(fn() => $env['service']->saveAdapter(EM0, input($env, EM0, ['mtu' => '9000'])));
restore_error_handler();
rename($env['root'] . '/cfg-away', $env['root'] . '/cfg');
verify($moved && $error instanceof RuntimeException, 'commit failure surfaced');
verify($env['config']() === $original && $flagsOf($env) === $flags && $kernel->interfaces['em0']['mtu'] === 1500, 'commit failure restores the adapter');

/* ---- apply recommended ---- */
$env = environment();
$r = $env['service']->applyRecommended(IX0, $env['service']->adapter(IX0)['revision']);
verify($r['reboot'] === false && $r['message'] === 'The recommended tuning was applied to ix0.', 'recommended applied');
verify(commands($env['kernel']->writes()) === ['ix0 -vlanhwtso', 'dev.ix.0.fc=0', 'dev.ix.0.iflib.tx_abdicate=1']
	&& $env['service']->adapter(IX0)['differences'] === [], 'recommended values live, no differences left');
verify(str_contains($env['config'](), '<tuning><fc>0</fc><tx_abdicate>1</tx_abdicate></tuning>') && $env['service']->adapter(IX0)['tuned'] === true, 'recommended values saved');
$r = $env['service']->saveProfile(['revision' => $env['service']->profile()['revision'], 'profile' => 'throughput', 'checksumDefaultOff' => false, 'hnAltq' => false]);
verify($r['reboot'] === false && $env['service']->profile()['profile'] === 'throughput' && $r['revision'] === $env['service']->profile()['revision'], 'throughput saved');
verify(sorted($env['kernel']->enabled('ix0')) === sorted(['RXCSUM', 'TXCSUM', 'VLAN_MTU', 'VLAN_HWTAGGING', 'JUMBO_MTU', 'VLAN_HWCSUM',
	'VLAN_HWFILTER', 'VLAN_HWTSO', 'RXCSUM_IPV6', 'TXCSUM_IPV6', 'HWSTATS', 'MEXTPG', 'TSO4', 'TSO6', 'LRO']),
	'throughput turns TSO and LRO on for ix0');
verify(in_array('LRO', $env['kernel']->enabled('em0'), true) && in_array('TSO4', $env['kernel']->enabled('em0'), true), 'em0 follows the profile');
verify(!in_array('TXCSUM', $env['kernel']->enabled('vtnet1'), true) && !in_array('TSO4', $env['kernel']->enabled('vtnet1'), true)
	&& !in_array('LRO', $env['kernel']->enabled('vtnet1'), true), 'VirtIO keeps checksum, TSO and LRO off');
$r = $env['service']->applyRecommended(IX0, $env['service']->adapter(IX0)['revision']);
verify($r['reboot'] === true && file_get_contents($env['boot']->path()) === "# Managed by FreeSense (Interfaces > NIC Settings). Changes are overwritten.\n"
	. "dev.ix.0.iflib.override_nrxds=\"2048\"\ndev.ix.0.iflib.override_ntxds=\"2048\"\n", 'descriptors need a reboot and go to the drop-in');
verify(thrown(fn() => $env['service']->saveProfile(['revision' => $env['service']->profile()['revision'], 'profile' => 'capture',
	'checksumDefaultOff' => false, 'hnAltq' => false])) === null, 'capture profile saved');
$error = thrown(fn() => $env['service']->applyRecommended(EM0, $env['service']->adapter(EM0)['revision']));
verify($error instanceof InvalidArgumentException && !$error instanceof InvalidField && str_contains($error->getMessage(), 'nothing to recommend'), 'capture recommends nothing');
verify(array_diff($env['kernel']->enabled('em0'), ['VLAN_MTU', 'JUMBO_MTU', 'HWSTATS', 'MEXTPG']) === [], 'capture turns every offload off');

/* ---- profile ---- */
$env = environment();
$error = thrown(fn() => $env['service']->saveProfile(['revision' => $env['service']->profile()['revision'], 'profile' => 'bogus',
	'checksumDefaultOff' => false, 'hnAltq' => false]));
verify($error instanceof InvalidField && $error->field === 'profile', 'invalid profile');
$error = thrown(fn() => $env['service']->saveProfile(['revision' => $env['service']->profile()['revision'], 'profile' => 'firewall',
	'checksumDefaultOff' => true, 'hnAltq' => false]));
verify($error instanceof InvalidField && $error->field === 'checksumDefaultOff', 'imported checksum override can only be cleared');
$error = thrown(fn() => $env['service']->saveProfile(['revision' => $env['service']->profile()['revision'], 'profile' => 'firewall', 'hnAltq' => 'yes', 'x' => 1]));
verify($error instanceof InvalidField && $error->field === 'x', 'profile input is checked');
$r = $env['service']->saveProfile(['revision' => $env['service']->profile()['revision'], 'profile' => 'latency', 'checksumDefaultOff' => false, 'hnAltq' => true]);
verify($r['reboot'] === true && str_contains($r['message'], 'ALTQ'), 'ALTQ change needs a reboot');
verify(str_contains($env['config'](), '<profile>latency</profile>') && str_contains($env['config'](), '<hn_altq_enable/>')
	&& $env['service']->profile()['hnAltq'], 'profile and ALTQ saved');
verify(
	file_get_contents(
	$env['boot']
	->path()) === "# Managed by FreeSense (Interfaces > NIC Settings). Changes are overwritten.\nhw.hn.vf_transparent=\"0\"\nhw.hn.use_if_start=\"1\"\nhw.vtnet.altq_disable=\"0\"\n",
	'ALTQ lines in the drop-in');
$r = $env['service']->saveProfile(['revision' => $env['service']->profile()['revision'], 'profile' => 'latency', 'checksumDefaultOff' => false, 'hnAltq' => false]);
verify($r['reboot'] === true && !file_exists($env['boot']->path()) && !str_contains($env['config'](), 'hn_altq_enable'), 'ALTQ off removes the lines');

$imported =
	str_replace('<system/>',
	'<system><nicsettings><profile>firewall</profile><checksum_default>off</checksum_default><adapters><aabbccddeeff><device>em0</device><tso>on</tso></aabbccddeeff></adapters></nicsettings></system>',
	CONFIG);
$env = environment($imported);
$p = $env['service']->profile();
verify($p['checksumDefaultOff'] && $p['checksumDefaultImported'], 'imported checksum override is read');
verify($env['service']->adapter(EM0)['profileDefaults']['checksum'] === 'off', 'imported override changes the default');
$r = $env['service']->saveProfile(['revision' => $p['revision'], 'profile' => 'firewall', 'checksumDefaultOff' => false, 'hnAltq' => false]);
verify(!str_contains($env['config'](), 'checksum_default') && !$env['service']->profile()['checksumDefaultImported'], 'override cleared');
$env['service']->saveAdapter(EM0, input($env, EM0));
verify(str_contains($env['config'](), '<' . EM0 . '>') && str_contains($env['config'](), '<aabbccddeeff>'), 'unrelated saved adapters survive');

$env = environment();
$env['service']->saveAdapter(EM0, input($env, EM0));
$original = $env['config']();
$flags = $flagsOf($env);
$env['kernel']->failWhen = static fn(array $a): bool => $a === ['/sbin/ifconfig', 'vtnet1', '-tso6'] || $a === ['/sbin/ifconfig', 'ix0', 'tso4'];
$request = ['revision' => $env['service']->profile()['revision'], 'profile' => 'throughput', 'checksumDefaultOff' => false, 'hnAltq' => true];
$error = thrown(fn() => $env['service']->saveProfile($request));
verify($error instanceof RuntimeException && str_contains($error->getMessage(), 'previous settings were restored'), 'profile apply failure');
$env['kernel']->failWhen = null;
verify($env['config']() === $original && $flagsOf($env) === $flags && !file_exists($env['boot']->path()),
	'earlier adapters and the drop-in are restored when a later adapter fails');

/* ---- inventory boundary ---- */
$env = environment();
$none = new NicInventory(NicInventory::VIRTUAL, new FakeSystemFacts());
verify($none->adapters() === [] && $none->adapter('em0') === null && $none->cpuCount() === 1 && $none->vmGuest() === 'none', 'unavailable commands give an empty inventory');
foreach ([['kvm', 'kvm', 8, 8], ['not text!', 'none', -2, 1], ['', 'none', 0, 1]] as [$guest, $expectedGuest, $cpus, $expectedCpus]) {
	$odd = new NicInventory(NicInventory::VIRTUAL, new FakeSystemFacts(['hw.ncpu' => $cpus, 'kern.vm_guest' => $guest]));
	verify($odd->vmGuest() === $expectedGuest && $odd->cpuCount() === $expectedCpus, "vm guest '{$guest}' and cpu count {$cpus} fall back");
}
$count = count($env['kernel']->log);
verify($env['inventory']->adapter('em0;rm') === null && $env['inventory']->adapter('-bad') === null && count($env['kernel']->log) === $count,
	'invalid device names never reach a command');
verify($env['inventory']->adapter('missing0') === null && NicInventory::physical('em0') && !NicInventory::physical('em0.10')
	&& !NicInventory::physical('lo0') && !NicInventory::physical('epair0a')
	&& NicInventory::physical('epair0a', str_replace('|epair', '', NicInventory::VIRTUAL)), 'physical filter');
foreach ($env['kernel']->log as $argv) {
	verify(in_array($argv[0], ['/sbin/ifconfig', '/sbin/sysctl'], true) && array_filter($argv, static fn($a): bool => !is_string($a)) === [],
		'fixed executables with string arguments');
}
$error = thrown(fn() => $env['applier']->restore(new FreeSense\Network\Nic\NicNativeState('gone0', ['lro'], ['lro'], null, [])));
verify($error instanceof RuntimeException, 'restore of a missing adapter fails');
$bare = new NicApplier($env['inventory'], static fn(array $argv): ?FreeSense\System\CommandOutput => null, $env['boot']);
$adapter = $env['inventory']->adapter('em0');
$error = thrown(fn() => $bare->apply($adapter, new EffectiveSettings(NicProfile::Firewall, array_fill_keys(['checksum', 'tso', 'lro', 'vlan', 'wol', 'ipsec'], 'on')),
	new AdapterSettings(array_fill_keys(['checksum', 'tso', 'lro', 'vlan', 'wol', 'ipsec'], 'inherit'), 1400, [])));
verify($error instanceof RuntimeException, 'an unavailable ifconfig fails the apply');

// A committed 1.2 backup is applied without saving the WebUI form first.
$backup = file_get_contents(__DIR__ . '/fixtures/legacy-1.2/default-config.xml');
$settings = '<hn_altq_enable/><nicsettings><adapters><' . EM0 . '><device>em0</device><mtu>1420</mtu>'
	. '<tuning><queues>2</queues></tuning></' . EM0 . '></adapters></nicsettings>';
$imported = FreeSense\Config\ConfigurationImporter12::import(str_replace('</system>', $settings . '</system>', $backup));
$lifecycle = environment($imported['xml']);
verify($lifecycle['service']->applySaved(), 'import rebuilds the NIC loader settings');
verify($lifecycle['kernel']->interfaces['em0']['mtu'] === 1420, 'boot restores the saved hardware MTU');
verify(str_contains($lifecycle['boot']->read(), 'dev.em.0.iflib.override_ntxqs="2"'), 'imported queues reach loader');
verify(!in_array('TXCSUM', $lifecycle['kernel']->enabled('vtnet1'), true), 'the inherited VirtIO guard applies at boot');
$lifecycle['kernel']->interfaces['em0']['mtu'] = 1500;
$lifecycle['kernel']->log = [];
$lifecycle['service']->applySaved('vlan0');
$lifecycle['service']->applySaved('gone0');
verify($lifecycle['kernel']->writes() === [], 'virtual and detached adapters are ignored');
$lifecycle['service']->applySaved('em0');
verify($lifecycle['kernel']->interfaces['em0']['mtu'] === 1420, 'arrival reapplies the saved MTU');
$lifecycle['kernel']->log = [];
verify(!$lifecycle['service']->applySaved() && $lifecycle['kernel']->writes() === [], 'a replay needs no new writes or reboot');
verify($lifecycle['config']() === $imported['xml'], 'reconciliation leaves the imported configuration byte-for-byte intact');

$failure = environment($imported['xml']);
$failure['kernel']->failWhen = static fn(array $argv): bool => $argv === ['/sbin/ifconfig', 'em0', 'mtu', '1420'];
$error = thrown(fn() => $failure['service']->applySaved());
verify($error instanceof RuntimeException && str_contains($error->getMessage(), 'em0'), 'a refusing NIC is identified');
verify($failure['kernel']->interfaces['em0']['mtu'] === 1500 && !in_array('TXCSUM', $failure['kernel']->enabled('vtnet1'), true),
	'a refusing NIC does not prevent the VirtIO guard on the next adapter');

echo "NicSettingsServiceTest passed ($checks checks)\n";
