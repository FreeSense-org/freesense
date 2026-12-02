<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\System\Native\SystemInfo;

/* Runs the real freesense-sysinfo binary where it exists (FreeBSD): every query against its fixture shape,
 * then hostile argument vectors that must all be refused. Elsewhere the test reports that it was skipped. */
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function checkNative(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

/** @return array{0:int,1:string} exit status and stdout of one helper run with an exact argument vector */
function runNative(array $args): array {
	$process = proc_open([SystemInfo::HELPER, ...$args], [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes, null, []);
	if ($process === false) throw new RuntimeException('Cannot run the helper.');
	$out = stream_get_contents($pipes[1]);
	fclose($pipes[1]);
	return [proc_close($process), (string)$out];
}

function typeOf(mixed $value): string {
	return match (true) {
		is_bool($value) => 'bool', is_int($value) => 'int', is_float($value) => 'number',
		is_string($value) => 'string', is_array($value) && array_is_list($value) => 'list', is_array($value) => 'object', default => 'null',
	};
}

function sameType(string $want, mixed $value): bool {
	return $want === typeOf($value) || ($want === 'number' && is_int($value));
}

if (!is_executable(SystemInfo::HELPER)) {
	echo 'Native helper tests skipped: ' . SystemInfo::HELPER . " is not installed here.\n";
	exit(0);
}
checkNative(runNative(['--version']) === [0, "1\n"], 'Version handshake');

$shapes = json_decode((string)file_get_contents(__DIR__ . '/fixtures/sysinfo-shapes.json'), true, 8, JSON_THROW_ON_ERROR);
foreach ($shapes as $name => $shape) {
	if (isset($shape['needs']) && !file_exists($shape['needs'])) {
		echo "Skipped $name ({$shape['needs']} missing).\n";
		continue;
	}
	[$code, $out] = runNative($shape['args']);
	if ($code !== 0 && ($shape['optional'] ?? false)) continue;
	checkNative($code === 0, "$name exit status $code");
	checkNative(str_ends_with($out, "\n") && strlen($out) < 4 * 1024 * 1024, "$name output framing");
	$data = json_decode($out, true, 16, JSON_THROW_ON_ERROR);
	$rows = $shape['kind'] === 'list' ? $data : [$data];
	checkNative(is_array($rows) && ($shape['kind'] !== 'list' || array_is_list($data)), "$name kind");
	checkNative($rows !== [] || ($shape['may_be_empty'] ?? false), "$name returned nothing");
	foreach ($rows as $row) {
		if (isset($shape['items'])) {
			checkNative(sameType($shape['items'], $row), "$name item should be {$shape['items']}");
			continue;
		}
		foreach ($shape['required'] as $key => $type) {
			checkNative(array_key_exists($key, $row) && sameType($type, $row[$key]), "$name field $key should be $type");
		}
	}
}

// Compare every active managed loader value with the native kenv utility without changing the boot environment.
foreach (['console', ...\FreeSense\System\Performance\PerformanceLoader::managedKeys()] as $key) {
	$process = proc_open(['/bin/kenv', '-q', $key], [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
	checkNative($process !== false, 'Run kenv');
	$booted = rtrim(stream_get_contents($pipes[1]), "\r\n");
	fclose($pipes[1]);
	if (proc_close($process) !== 0) continue;
	[$code, $out] = runNative(['kenv', $key]);
	checkNative($code === 0 && json_decode($out, true, flags: JSON_THROW_ON_ERROR) === ['name' => $key, 'value' => $booted], "Booted value for $key");
}

/* Hostile argument vectors: every one is refused with status 1 and no output. */
$long = str_repeat('a', 70);
$hostile = [
	[], [''], ['-h'], ['--version', 'x'], ['unknown'], ['uptime', 'x'], ['loadavg', 'x'], ['memory', 'x'], ['mounts', 'x'], ['interfaces', 'x'],
	['sysctl'], ['sysctl', ''], ['sysctl', 'kern.ostype', 'x'], ['sysctl', 'KERN.ostype'], ['sysctl', 'kern.ostype.'], ['sysctl', 'kern..x'],
	['sysctl', 'kern.ostype;id'], ['sysctl', "kern.ostype\n"], ['sysctl', 'kern ostype'], ['sysctl', '$(id)'], ['sysctl', $long],
		['sysctl', 'security.jail.param.x'], ['sysctl', 'security.jail.jailed.x'], ['sysctl', 'security.jail.jailedx'],
		['sysctl', 'security.bsd.see_other_uids'], ['sysctl-tree', 'security.jail.jailed'],
	['bpf', 'x'], ['wlan-stations'], ['wlan-stations', ''], ['wlan-stations', 'em0'], ['wlan-stations', 'lo0'], ['wlan-stations', 'nonexistent0'], ['wlan-stations', 'Em0'], ['wlan-stations', '0em'], ['wlan-stations', 'em0;id'], ['wlan-stations', 'wlan-0'], ['wlan-stations', 'wlan0 '], ['wlan-stations', "wlan0
"], ['wlan-stations', str_repeat('a', 16)], ['wlan-stations', 'wlan0', 'x'], ['wlan-stations', '../wlan0'],
	['sysctl', 'kern.hostuuid'], ['sysctl', 'kern.hostid'], ['sysctl', 'kern.geom.eli.key'], ['sysctl', 'kern.arandom'], ['sysctl', 'kern.random.harvest.mask'],
	['sysctl', 'debug.x'], ['sysctl', 'kern.nonexistent_oid_x'],
	['sysctl', 'dev.%em.0.desc'], ['sysctl', 'dev.em.0.d%esc'], ['sysctl', '%dev.em.0.desc'], ['sysctl', 'dev.em.0.%desc.x'], ['sysctl', 'dev.em.0%desc'], ['sysctl', 'dev.em.0.%'],
	['sysctl', 'dev.em.0.%des%c'], ['sysctl', 'dev.em.0.%DESC'], ['sysctl', 'kern.%hostid'],
	['sysctl-tree'], ['sysctl-tree', ''], ['sysctl-tree', 'dev.em.0', 'x'], ['sysctl-tree', 'Dev'], ['sysctl-tree', 'dev.'], ['sysctl-tree', 'dev..em'], ['sysctl-tree', '.dev'],
	['sysctl-tree', 'dev.em.0;id'], ['sysctl-tree', "dev\n"], ['sysctl-tree', 'dev em'], ['sysctl-tree', '$(id)'], ['sysctl-tree', $long],
		['sysctl-tree', '%dev'], ['sysctl-tree', 'dev.%em.0'],
	['sysctl-tree', 'security'], ['sysctl-tree', 'security.jail'], ['sysctl-tree', 'debug'], ['sysctl-tree', 'kern.hostuuid'],
		['sysctl-tree', 'kern.hostid'], ['sysctl-tree', 'kern.geom.eli.key'],
	['sysctl-tree', 'kern.random'], ['sysctl-tree', 'kern.arandom'], ['sysctl-tree', 'kern.nonexistent_oid_x'], ['sysctl-tree', 'user'],
		['sysctl-tree', 'x'], ['sysctl-tree', 'dev.em.0.%desc.x'],
	['kenv'], ['kenv', 'kernelname'], ['kenv', 'smbios.'], ['kenv', 'SMBIOS.x'], ['kenv', 'smbios.x', 'y'], ['kenv', $long],
	['routes'], ['routes', 'ip'], ['routes', 'unix'], ['routes', 'inet', '256'], ['routes', 'inet', '-1'], ['routes', 'inet', 'x'],
		['routes', 'inet', ''], ['routes', 'inet', '1', '2'],
	['neighbours'], ['neighbours', 'unix'], ['neighbours', 'inet', 'x'], ['neighbours', 'ip'],
	['processes', 'x'], ['sockets'], ['sockets', 'ipx'], ['sockets', 'inet', 'x'], ['sockets', ''],
	['holders'], ['holders', '/etc/passwd'], ['holders', '/var/../etc/passwd'], ['holders', '/var//log/x'], ['holders', '/var/log/'],
		['holders', '/var/log/x y'], ['holders', 'var/log/x'], ['holders', '/var/log/messages', 'x'],
	['pidfile'], ['pidfile', '/etc/passwd'], ['pidfile', '/var/log/messages'], ['pidfile', '/var/run/../etc/x'], ['pidfile', '/var/run//x'],
		['pidfile', '/var/run/a b'], ['pidfile', '/var/run/x', 'y'],
	['pf-status', 'x'], ['pf-tables', 'x'], ['pf-table'], ['pf-table', ''], ['pf-table', 'a b'], ['pf-table', 'a/b'], ['pf-table', str_repeat('a', 32)], ['pf-table', 't', 'x'],
	['pf-limits', 'x'], ['pf-timeouts', 'x'], ['pf-rules', 'x'], ['pf-labels', 'x'], ['pf-sources', 'x'], ['pf-queues', 'x'], ['pf-interfaces', ''],
		['pf-interfaces', 'Em0'], ['pf-interfaces', '0em'], ['pf-interfaces', 'em0;id'],
	['pf-interfaces', 'em 0'], ['pf-interfaces', 'em0/x'], ['pf-interfaces', '-em0'], ['pf-interfaces', str_repeat('a', 16)], ['pf-interfaces', 'em0', 'x'], ['pf-interfaces', "em0
"], ['pf-interfaces', '../x'],
	['pf-anchors', 'x'], ['pf-anchors', ''], ['pf-anchors', '*'], ['pf-anchors', '-a'], ['pf-ethernet', 'x'], ['pf-ethernet', ''], ['pf-ethernet', 'ey'], ['pf-ethernet', '-v'],
	['pf-status', ''], ['pf-limits', ''], ['pf-rules', '-a'], ['pf-sources', 'inet'], ['pf-labels', 'ssh'],
	['pf-states', '0'], ['pf-states', '50001'], ['pf-states', 'x'], ['pf-states', '-1'], ['pf-states', '1', '2'], ['pf-states', ''],
];
/* Tree: every row is a readable scalar under the prefix, a leaf prefix returns itself, a % component works. */
foreach (['dev.em.0', 'dev.em.0.iflib', 'dev.cpu.0', 'kern.ipc'] as $prefix) {
	[$code, $out] = runNative(['sysctl-tree', $prefix]);
	if ($code !== 0) {
		checkNative(str_starts_with($prefix, 'dev.em'), "tree $prefix");
		echo "Skipped tree $prefix (not present here).\n";
		continue;
	}
	$rows = json_decode($out, true, 8, JSON_THROW_ON_ERROR);
	checkNative(is_array($rows) && array_is_list($rows) && $rows !== [] && count($rows) <= 4096, "tree $prefix rows");
	foreach ($rows as $row) {
		checkNative(array_keys($row) === ['name', 'value'] && is_string($row['name']), "tree $prefix row shape");
		checkNative($row['name'] === $prefix || str_starts_with($row['name'], $prefix . '.'), "tree $prefix name {$row['name']}");
		checkNative(is_int($row['value']) || is_string($row['value'])
			|| (is_array($row['value']) && array_is_list($row['value'])
			&& array_filter($row['value'], static fn($v): bool => !is_int($v)) === []), "tree $prefix value type of {$row['name']}");
		checkNative(preg_match('/key|secret|password|random|uuid|hostid|entropy/', $row['name']) !== 1, "tree denied name {$row['name']}");
	}
}
[$code, $out] = runNative(['sysctl-tree', 'hw.ncpu']);
checkNative($code === 0 && json_decode($out, true)[0]['name'] === 'hw.ncpu', 'tree of a leaf');
[$code, $out] = runNative(['sysctl-tree', 'dev']);
checkNative($code === 0 && strlen($out) < 4 * 1024 * 1024 && count(json_decode($out, true)) <= 4096, 'tree dev is bounded');
[$code, $out] = runNative(['sysctl', 'dev.cpu.0.%driver']);
checkNative($code === 0 && json_decode($out, true) === ['name' => 'dev.cpu.0.%driver', 'value' => 'cpu'], 'sysctl with a % component');

/* Extra interface fields are optional; when present they must have the documented types. */
[$code, $out] = runNative(['interfaces']);
foreach (json_decode($out, true) as $if) {
	checkNative(is_int($if['counters']['out_drops'] ?? null), "{$if['name']} out_drops");
	foreach ($if['addresses'] as $address) {
		checkNative($address['family'] !== 'inet6' || (isset($address['flags']) && array_is_list($address['flags'])), "{$if['name']} inet6 flags");
		checkNative(!isset($address['broadcast']) || filter_var($address['broadcast'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false, "{$if['name']} broadcast");
	}
	checkNative(!isset($if['nd6_options']) || array_is_list($if['nd6_options']), "{$if['name']} nd6_options");
	if (isset($if['vlan'])) {
		checkNative(is_int($if['vlan']['tag']) && is_string($if['vlan']['parent'])
			&& (is_string($if['vlan']['proto']) || $if['vlan']['proto'] === null)
			&& (is_int($if['vlan']['pcp']) || $if['vlan']['pcp'] === null), "{$if['name']} vlan");
	}
	if (isset($if['lagg'])) {
		checkNative(is_string($if['lagg']['proto']) && is_string($if['lagg']['hash']) && array_is_list($if['lagg']['ports']), "{$if['name']} lagg");
		foreach ($if['lagg']['ports'] as $port) {
			checkNative(is_string($port['name']) && array_is_list($port['flags']), "{$if['name']} lagg port");
		}
	}
	checkNative(!isset($if['ssid']) || is_string($if['ssid']), "{$if['name']} ssid");
	checkNative(!isset($if['channel']) || is_int($if['channel']), "{$if['name']} channel");
	checkNative(!isset($if['sfp']) || (is_string($if['sfp']['plugged']) && is_string($if['sfp']['vendor'])), "{$if['name']} sfp");
}
/* The checksum is "0x" and 32 lowercase hex digits. */
if (file_exists('/dev/pf')) {
	[$code, $out] = runNative(['pf-status']);
	checkNative($code === 0 && preg_match('/\A0x[0-9a-f]{32}\z/D', (string)(json_decode($out, true)['checksum'] ?? '')) === 1, 'pf-status checksum format');
}
/* With FREESENSE_SYSINFO_PF_LOADED=1 the lab has loaded: ether anchor "ey" all / ether pass in on em0 proto 0x0800 label "l1" /
 * ether pass all / pass all keep state / anchor "x" / anchor "x/z". */
if (getenv('FREESENSE_SYSINFO_PF_LOADED') === '1') {
	[$code, $out] = runNative(['pf-anchors']);
	checkNative($code === 0 && json_decode($out, true) === ['x', 'ey'], 'pf-anchors with loaded anchors: ' . $out);
	[$code, $out] = runNative(['pf-ethernet']);
	$eth = json_decode($out, true);
	checkNative($code === 0 && count($eth) === 3 && $eth[0]['action'] === 'anchor' && $eth[0]['anchor'] === 'ey'
		&& $eth[1]['action'] === 'pass' && $eth[1]['direction'] === 'in' && $eth[1]['interface'] === 'em0' && $eth[1]['protocol'] === 0x0800
		&& $eth[1]['label'] === 'l1' && $eth[1]['labels'] === ['l1'] && $eth[2]['action'] === 'pass' && $eth[2]['direction'] === 'any'
		&& $eth[2]['number'] === 2 && $eth[2]['label'] === '' && $eth[2]['labels'] === [], 'pf-ethernet with loaded rules: ' . $out);
	[$code, $out] = runNative(['pf-status']);
	checkNative($code === 0 && json_decode($out, true)['checksum'] !== '0xd41d8cd98f00b204e9800998ecf8427e', 'loaded ruleset has a checksum');
	echo "Loaded pf anchors and Ethernet rules checked.\n";
}
foreach ($hostile as $args) {
	[$code, $out] = runNative($args);
	checkNative($code === 1 && $out === '', 'Hostile vector was not refused: ' . json_encode($args));
}
echo 'Native helper tests passed: ' . count($shapes) . ' queries, ' . count($hostile) . " hostile vectors.\n";
