<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Exercise scoped protocol and port edits through the operator CLI and saved XML. */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\PolicyPreview;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/fixtures/HostDefaultLines.php';

function checkTransport(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

function transportCli(string $dir, array $args, ?array $rows = null, ?string $errorField = null): string {
	$command = [PHP_BINARY, dirname(__DIR__) . '/src/usr/local/sbin/freesense-firewall', ...$args];
	$process = proc_open($command, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes,
		env_vars: ['FREESENSE_CONFIG_DIR' => $dir] + getenv());
	if ($rows !== null) {
		fwrite($pipes[0], json_encode($rows, JSON_THROW_ON_ERROR));
	}
	fclose($pipes[0]);
	$output = stream_get_contents($pipes[1]);
	$error = stream_get_contents($pipes[2]);
	fclose($pipes[1]);
	fclose($pipes[2]);
	$code = proc_close($process);
	if ($errorField === null) {
		checkTransport($code === 0 && $error === '', 'Unexpected CLI error: ' . $error);
	} else {
		checkTransport($code !== 0 && $output === '' && str_contains($error, $errorField), 'Expected field refusal for ' . $errorField);
	}
	return $output;
}

$dir = sys_get_temp_dir() . '/freesense-transport-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$id = str_repeat('1', 32);
	$section = '<firewall><rule id="' . $id . '" enabled="true" action="pass" source="any" destination="any"/></firewall>';
	$store->save('<freesense format="2.0">' . $section . '</freesense>');
	$base = ['action' => 'pass', 'source' => 'any', 'destination' => 'any'];
	$old = ['id' => $id, 'enabled' => true] + $base;
	$original = json_decode(transportCli($dir, ['list']), true, flags: JSON_THROW_ON_ERROR);
	$material = "freesense-lan-policy-v1\n" . json_encode([$old], JSON_THROW_ON_ERROR);
	checkTransport($original === ['revision' => hash('sha256', $material), 'rules' => [$old]], 'The unbound transit revision changed.');
	$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if></lan></interfaces>' . $section . '</freesense>');
	$revision = hash('sha256', $material . "\ninternal-links\n" . '{"lan":{"device":"em0"}}');
	$bound = json_decode(transportCli($dir, ['list']), true, flags: JSON_THROW_ON_ERROR);
	checkTransport($bound === ['revision' => $revision, 'rules' => [$old]], 'The assigned interface must participate in the edit revision.');
	$denied = ['action' => 'block', 'source' => 'any', 'destination' => 'any', 'protocol' => 'tcp/udp',
		'source_port' => 1, 'source_port_end' => 3, 'destination_port' => 65535];
	$allowed = $base + ['protocol' => 'udp', 'source_port' => 65535, 'destination_port' => 1, 'destination_port_end' => 65535];
	$off = ['enabled' => false] + $base + ['protocol' => 'tcp', 'destination_port' => 22];
	$next = json_decode(transportCli($dir, ['save', $revision],
		[['id' => $id, 'enabled' => true] + $denied, ['enabled' => true] + $allowed, $off]), true, flags: JSON_THROW_ON_ERROR);
	checkTransport($next['rules'][0] === ['id' => $id, 'enabled' => true] + $denied
		&& $next['rules'][2]['enabled'] === false && $next['rules'][2]['destination_port'] === 22
		&& $next === json_decode(transportCli($dir, ['list']), true, flags: JSON_THROW_ON_ERROR), 'Transport edit lost identity, type or position.');
	$lines = "block drop all\npass quick on lo0 all\nblock drop in quick on em0 inet proto tcp from any port 1:3 to any port 65535\n"
		. "block drop in quick on em0 inet proto udp from any port 1:3 to any port 65535\n"
		. "pass in quick on em0 inet proto udp from any port 65535 to any port 1:65535 tag FS_LAN_PASS keep state (floating)\n"
		. "pass out quick inet all tagged FS_LAN_PASS keep state (floating)\n";
	checkTransport(withoutHostDefaults(transportCli($dir, ['preview-saved'])) === $lines && transportCli($dir, ['preview'], [$denied, $allowed]) === $lines,
		'Combined protocols, bounded endpoints or disabled rules compiled incorrectly.');
	$xml = $store->read();
	$same = $next['rules'];
	$same[0]['destination_port_end'] = $same[0]['destination_port'];
	checkTransport(json_decode(transportCli($dir, ['save', $next['revision']], $same), true) === $next && $store->read() === $xml,
		'Equivalent single-port bounds produced a new revision.');
	checkTransport(transportCli($dir, ['preview'], [$base + ['protocol' => 'any']]) === (new PolicyPreview())->render([$base], 'em0'),
		'Explicit unrestricted protocol changed the candidate.');
	foreach ([
		[['protocol' => 'dccp'], 'protocol'], [['protocol' => null], 'protocol'], [['source_port' => 80], 'requires TCP, UDP or SCTP'],
		[['protocol' => 'udp', 'source_port_end' => 1], 'source_port'], [['protocol' => 'tcp', 'destination_port' => 0], 'destination_port'],
		[['protocol' => 'tcp', 'destination_port' => 65536], 'destination_port'], [['protocol' => 'tcp', 'source_port' => '53'], 'source_port'],
		[['protocol' => 'tcp', 'source_port' => true], 'source_port'], [['protocol' => 'tcp', 'source_port' => 7, 'source_port_end' => 4], 'source_port_end'],
		[['protocol' => 'udp', 'destination_port' => 10, 'destination_port_end' => null], 'destination_port_end'],
		[['protocol' => 'icmp', 'source_port' => 1], 'requires TCP, UDP or SCTP'],
		[['protocol' => 'tcp', 'icmp_types' => [8]], 'icmp_types'], [['protocol' => 'icmp', 'icmp_types' => []], 'icmp_types'],
		[['protocol' => 'icmp', 'icmp_types' => [8, 8]], 'icmp_types'], [['protocol' => 'icmp', 'icmp_types' => [256]], 'icmp_types'],
		[['protocol' => 'icmp', 'icmp_types' => [-1]], 'icmp_types'], [['protocol' => 'icmp', 'icmp_types' => ['8']], 'icmp_types'],
	] as [$extra, $field]) {
		transportCli($dir, ['save', $next['revision']], [$old, ['enabled' => false] + $base + $extra], $field);
		checkTransport($store->read() === $xml, 'An invalid disabled transport record changed saved XML.');
	}
	$icmp = $base + ['protocol' => 'icmp', 'icmp_types' => [8, 0, 39, 255]];
	$saved = json_decode(transportCli($dir, ['save', $next['revision']], [['enabled' => true] + $icmp]), true);
	checkTransport($saved['rules'][0]['icmp_types'] === [8, 0, 39, 255] && str_contains($store->read(), 'icmp_types="8,0,39,255"')
		&& $saved === json_decode(transportCli($dir, ['list']), true), 'ICMP types lost order, numeric zero or numeric type in storage.');
	$compiled = transportCli($dir, ['preview-saved']);
	preg_match_all('/inet proto icmp from any to any icmp-type ([0-9]+)/', $compiled, $matches);
	checkTransport($matches[1] === ['8', '0', '39', '255']
		&& !str_contains(transportCli($dir, ['preview'], [$base + ['protocol' => 'icmp']]), 'icmp-type'),
		'Explicit selections and unrestricted ICMP did not produce the expected native candidates.');
	$store->save(str_replace('icmp_types="8,0,39,255"', 'icmp_types="08,0"', $store->read()));
	transportCli($dir, ['list'], errorField: 'icmp_types');
	$store->save(str_replace('source_port="1"', 'source_port="001"', $xml));
	transportCli($dir, ['list'], errorField: 'source_port');
	echo "Protocol and port CLI, original revisions, disabled records, bounds and native rule order passed.\n";
} finally {
	foreach (array_diff(scandir($dir), ['.', '..']) as $name) {
		unlink($dir . '/' . $name);
	}
	rmdir($dir);
}
