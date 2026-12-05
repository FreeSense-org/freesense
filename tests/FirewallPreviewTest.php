<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\PolicyPreview;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function checkPreview(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

/** Compare file identity as well as contents to detect replacement with equivalent settings. */
function previewFiles(string $directory): array {
	clearstatcache();
	$result = [];
	foreach (array_diff(scandir($directory), ['.', '..']) as $name) {
		$path = $directory . '/' . $name;
		$result[$name] = [fileinode($path), filemtime($path), fileperms($path), hash_file('sha256', $path)];
	}
	return $result;
}

function expectPreview(string $directory, string $json, ?string $expected, string $label, ?string $diagnostic = null): string {
	$before = previewFiles($directory);
	$command = [PHP_BINARY, dirname(__DIR__) . '/src/usr/local/sbin/freesense-firewall', 'preview'];
	$stdout = tmpfile();
	$stderr = tmpfile();
	try {
		$process = proc_open($command, [0 => ['pipe', 'r'], 1 => $stdout, 2 => $stderr], $pipes,
			env_vars: ['FREESENSE_CONFIG_DIR' => $directory] + getenv());
		checkPreview(is_resource($process), "$label: failed to launch the preview command");
		try {
			checkPreview(fwrite($pipes[0], $json) === strlen($json), "$label: input delivery failed");
		} finally {
			fclose($pipes[0]);
			$code = proc_close($process);
		}
		rewind($stdout);
		rewind($stderr);
		$output = stream_get_contents($stdout);
		$error = stream_get_contents($stderr);
		if ($expected === null) {
			checkPreview($code !== 0 && $output === '' && trim($error) !== '',
				"$label: refused previews must report failure and emit no candidate rules");
			if ($diagnostic !== null) {
				checkPreview(str_contains($error, $diagnostic), "$label: unexpected refusal reason");
			}
		} else {
			checkPreview($code === 0 && $output === $expected && $error === '',
				"$label: expected the complete ordered PF preview");
		}
		checkPreview($before === previewFiles($directory), "$label: preview changed saved state");
		return $error;
	} finally {
		fclose($stdout);
		fclose($stderr);
	}
}

/** Give same-byte writes a distinct modification time from the fixture. */
function setPreviewInterfaces(ConfigurationStore $store, string $directory, string $interfaces): void {
	$store->save('<freesense format="2.0">' . $interfaces . '<system><hostname>lab</hostname></system></freesense>');
	foreach (array_keys(previewFiles($directory)) as $name) {
		checkPreview(touch($directory . '/' . $name, 946684800), 'Could not timestamp the fixture');
	}
}

$directory = sys_get_temp_dir() . '/freesense-firewall-preview-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
try {
	$store = new ConfigurationStore($directory);
	$store->initialize();
	$lan = '<lan><enable/><if>em0</if></lan>';
	setPreviewInterfaces($store, $directory, '<interfaces>' . $lan . '</interfaces>');
	$deny = "block drop all\npass quick on lo0 all\n";
	$exception = ['action' => 'pass', 'source' => '192.0.2.10', 'destination' => '198.51.100.0/24'];
	$subnetBlock = ['action' => 'block', 'source' => '192.0.2.0/24', 'destination' => 'any'];
	$dnsHost = ['action' => 'pass', 'source' => 'any', 'destination' => '203.0.113.53'];
	$pass = "pass in quick on em0 inet from 192.0.2.10 to 198.51.100.0/24 tag FS_LAN_PASS keep state (floating)\n";
	$block = "block drop in quick on em0 inet from 192.0.2.0/24 to any\n";
	$host = "pass in quick on em0 inet from any to 203.0.113.53 tag FS_LAN_PASS keep state (floating)\n";
	$forward = "pass out quick inet all tagged FS_LAN_PASS keep state (floating)\n";
	$encode = static fn(array $rules): string => json_encode($rules, JSON_THROW_ON_ERROR);
	$ordered = $encode([$exception, $subnetBlock, $dnsHost]);
	expectPreview($directory, '[]', $deny, 'empty policy');
	expectPreview($directory, str_repeat(' ', 1048574) . '[]', $deny, 'policy at the 1 MiB boundary');
	expectPreview($directory, $ordered, $deny . $pass . $block . $host . $forward, 'narrow exception before broader block');
	expectPreview($directory, $ordered, $deny . $pass . $block . $host . $forward, 'repeated preview');
	$rejected = 'untrusted-destination.invalid';
	$error = expectPreview($directory, $encode([$exception, array_replace($dnsHost, ['destination' => $rejected])]),
		null, 'invalid second destination', 'Rule 2 destination');
	checkPreview(!str_contains($error, $rejected), 'Preview echoed the rejected destination');
	expectPreview($directory, $encode([$subnetBlock, $exception]), $deny . $block . $pass . $forward, 'reversed first match');
	expectPreview($directory, $encode(array_fill(0, PolicyPreview::MAX_RULES, $subnetBlock)), $deny . str_repeat($block, PolicyPreview::MAX_RULES), PolicyPreview::MAX_RULES . ' rules');
	$allNetworks = ['action' => 'block', 'source' => '0.0.0.0/0', 'destination' => '203.0.113.21/32'];
	expectPreview($directory, $encode([$allNetworks]), $deny . "block drop in quick on em0 inet from 0.0.0.0/0 to 203.0.113.21/32\n",
		'canonical zero-prefix and host-prefix networks');

	$escaped = <<<'JSON'
[
  { "s\u006furce"  : "any", "destin\u0061tion": "203.0.113.53", "action": "p\u0061ss" }
]
JSON;
	expectPreview($directory, $escaped, $deny . $host . $forward, 'escaped names and values with whitespace');
	foreach ([
		'action' => '{"action":"block","action":"pass","source":"any","destination":"any"}',
		'source' => '{"source":"192.0.2.1","action":"pass","\u0073ource":"any","destination":"any"}',
		'destination' => '{"destin\u0061tion":"any","source":"any","action":"block","destination":"any"}',
	] as $name => $duplicate) {
		expectPreview($directory, '[' . $encode($exception) . ',' . $duplicate . ']', null, "later duplicate $name",
			'unique field names');
	}
	foreach (['prefix:tail', '"action":"pass"', '\\"source":', 'ends with \\'] as $text) {
		// Only the renderer should reject this string. Its contents introduce no additional JSON members.
		expectPreview($directory, $encode([array_replace($exception, ['source' => $text])]), null, 'quoted punctuation',
			'Rule 1 source');
	}

	foreach ([
		'empty input' => '', 'broken JSON' => '[', 'scalar root' => 'true', 'null root' => 'null',
		'object root' => '{}', 'numeric-key object root' => '{"0":{"action":"pass","source":"any","destination":"any"}}',
		'array rule' => '[["pass","any","any"]]', 'null rule' => '[null]', 'boolean rule' => '[false]',
		'missing destination' => '[{"source":"any","action":"block"}]',
		'unknown rule field' => $encode([$exception + ['port' => '53']]),
		'wrong action type' => $encode([array_replace($exception, ['action' => 1])]),
		'wrong source type' => $encode([array_replace($exception, ['source' => ['any']])]),
		'wrong destination type' => $encode([array_replace($exception, ['destination' => false])]),
		'unsupported action' => $encode([array_replace($exception, ['action' => 'allow'])]),
		'host bits in network' => $encode([array_replace($exception, ['source' => '192.0.2.17/24'])]),
		'malformed prefix' => $encode([array_replace($exception, ['destination' => '198.51.100.0/33'])]),
		'IPv6 destination' => $encode([array_replace($exception, ['destination' => '2001:db8::1'])]),
		'bad later rule' => $encode([$exception, $subnetBlock, array_replace($dnsHost, ['source' => 'example.invalid'])]),
		(PolicyPreview::MAX_RULES + 1) . ' rules' => $encode(array_fill(0, PolicyPreview::MAX_RULES + 1, $subnetBlock)),
		'input over 1 MiB' => str_repeat(' ', 1048575) . '[]',
	] as $label => $bad) {
		expectPreview($directory, $bad, null, $label);
	}

	setPreviewInterfaces($store, $directory, '<interfaces><lan><enable/><if>em0</if><device>vlan12</device></lan></interfaces>');
	expectPreview($directory, $encode([$exception]), $deny . str_replace('on em0 ', 'on vlan12 ', $pass) . $forward,
		'effective LAN device');
	foreach ([
		'missing LAN' => '<interfaces/>', 'disabled LAN' => '<interfaces><lan><if>em0</if></lan></interfaces>',
		'duplicate LAN' => '<interfaces>' . $lan . $lan . '</interfaces>',
		'duplicate containers' => '<interfaces>' . $lan . '</interfaces><interfaces/>',
		'missing port' => '<interfaces><lan><enable/><device>em0</device></lan></interfaces>',
		'duplicate port' => '<interfaces><lan><enable/><if>em0</if><if>em1</if></lan></interfaces>',
		'duplicate override' => '<interfaces><lan><enable/><if>em0</if><device>em1</device><device>em2</device></lan></interfaces>',
		'invalid override' => '<interfaces><lan><enable/><if>em0</if><device>em 1</device></lan></interfaces>',
		'PF keyword as device' => '<interfaces><lan><enable/><if>em0</if><device>inet6</device></lan></interfaces>',
		'loopback port' => '<interfaces><lan><enable/><if>lo0</if></lan></interfaces>',
		'conflicting assignment' => '<interfaces>' . $lan . '<wan><enable/><if>em0</if></wan></interfaces>',
		'padded competing assignment' => '<interfaces>' . $lan . '<wan><if> em0 </if></wan></interfaces>',
	] as $label => $interfaces) {
		setPreviewInterfaces($store, $directory, $interfaces);
		expectPreview($directory, $ordered, null, $label);
	}
} finally {
	foreach (array_diff(scandir($directory), ['.', '..']) as $file) {
		unlink($directory . '/' . $file);
	}
	rmdir($directory);
}
echo "Firewall preview command checks passed.\n";
