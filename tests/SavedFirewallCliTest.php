<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Config\ConfigurationStore;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/fixtures/HostDefaultLines.php';

function firewallCli(string $directory, array $args, string $input = '', int $expected = 0): string {
	$cli = dirname(__DIR__) . '/src/usr/local/sbin/freesense-firewall';
	$out = tmpfile();
	$err = tmpfile();
	try {
		$proc = proc_open([PHP_BINARY, $cli, ...$args], [0 => ['pipe', 'r'], 1 => $out, 2 => $err], $pipes,
			env_vars: ['FREESENSE_CONFIG_DIR' => $directory] + getenv());
		if (!is_resource($proc)) {
			throw new RuntimeException('Could not start the firewall CLI.');
		}
		try {
			if (fwrite($pipes[0], $input) !== strlen($input)) {
				throw new RuntimeException('Could not supply the rule fixture.');
			}
		} finally {
			fclose($pipes[0]);
			$status = proc_close($proc);
		}
		rewind($out);
		rewind($err);
		$output = stream_get_contents($out);
		$error = stream_get_contents($err);
		if ($status !== $expected || ($expected === 0 ? $error !== '' : ($output !== '' || $error === ''))) {
			throw new RuntimeException("Unexpected {$args[0]} result ($status). $error");
		}
		return $output;
	} finally {
		fclose($out);
		fclose($err);
	}
}

$dir = sys_get_temp_dir() . '/freesense-policy-cli-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if></lan></interfaces>'
		. '<system><hostname>fixture</hostname></system></freesense>');
	$decode = static fn(string $text): array => json_decode($text, true, flags: JSON_THROW_ON_ERROR);
	$encode = static fn(array $items): string => json_encode($items, JSON_THROW_ON_ERROR);
	$before = $decode(firewallCli($dir, ['list']));
	$first = ['enabled' => true, 'action' => 'pass', 'source' => '192.0.2.10', 'destination' => 'any'];
	$second = ['enabled' => false, 'action' => 'block', 'source' => '192.0.2.0/24', 'destination' => 'any'];
	$saved = $decode(firewallCli($dir, ['save', $before['revision']], $encode([$first, $second])));
	if ($saved['revision'] === $before['revision'] || count($saved['rules']) !== 2 ||
		$saved['rules'][0]['id'] === $saved['rules'][1]['id'] || $saved !== $decode(firewallCli($dir, ['list']))) {
		throw new RuntimeException('The saved list did not round-trip with stable identifiers.');
	}
	$preview = firewallCli($dir, ['preview-saved']);
	$enabled = $first;
	unset($enabled['enabled']);
	if (withoutHostDefaults($preview) !== firewallCli($dir, ['preview'], $encode([$enabled]))) {
		throw new RuntimeException('Saved preview differed from the equivalent enabled rule.');
	}
	$xml = $store->read();
	firewallCli($dir, ['save', $before['revision']], '[]', 75);
	firewallCli($dir, ['save', $saved['revision']], '[{"action":"pass","action":"block"}]', 1);
	firewallCli($dir, ['save'], '[]', 64);
	if ($store->read() !== $xml) {
		throw new RuntimeException('A refused save changed the configuration.');
	}
	$second = $saved['rules'][1];
	$second['enabled'] = true;
	$next = $decode(firewallCli($dir, ['save', $saved['revision']], $encode([$second, $saved['rules'][0]])));
	if ($next['rules'][0]['id'] !== $second['id'] ||
		!str_starts_with(withoutHostDefaults(firewallCli($dir, ['preview-saved'])), "block drop all\npass quick on lo0 all\nblock drop in quick on em0 inet ")) {
		throw new RuntimeException('A reorder or toggle lost its identity or evaluation order.');
	}
} finally {
	foreach (array_diff(scandir($dir), ['.', '..']) as $file) {
		unlink($dir . '/' . $file);
	}
	rmdir($dir);
}
echo "Saved firewall CLI, stale edits, rule identity and preview checks passed.\n";
