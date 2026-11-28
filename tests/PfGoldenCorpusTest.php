<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/*
 * The default-policy golden corpus (tests/fixtures/pf-golden): the exact PF text the policy compiler emits for every
 * variant of the default configuration. It is the reference for the native pf layer (planning/pf-native-layer.md):
 * the structured model must reproduce each file byte for byte, and each file must load to the same kernel ruleset as
 * the model on the builder VM. This test keeps the corpus honest against today's compiler.
 */

use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\Firewall\DefaultPolicy;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\SavedCandidate;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/fixtures/TestPacketFilter.php';

function goldenCheck(bool $ok, string $reason): void {
	if (!$ok) {
		throw new RuntimeException($reason);
	}
}

function goldenRemove(string $path): void {
	foreach (glob($path . '/{,.}*', GLOB_BRACE) ?: [] as $entry) {
		if (basename($entry) === '.' || basename($entry) === '..') {
			continue;
		}
		is_dir($entry) ? goldenRemove($entry) : unlink($entry);
	}
	@rmdir($path);
}

/** Compile one variant exactly as the generator did: confirm the default policy, pin the random rule identifiers, recompile. */
function goldenText(string $xml): string {
	$dir = sys_get_temp_dir() . '/freesense-pf-golden-' . bin2hex(random_bytes(6));
	mkdir($dir, 0700);
	try {
		$store = new ConfigurationStore($dir);
		$store->save($xml);
		$service = new PolicyActivation($store, new ActivationJournal($dir), new TestPacketFilter());
		$result = (new DefaultPolicy($store, $service))->ensure();
		goldenCheck($result['state'] === 'confirmed', 'The default policy was not confirmed: ' . $result['message']);
		$count = 0;
		$store->save(preg_replace_callback('/(<rule\b[^>]*?\bid=")[0-9a-f]{32}(")/', static function (array $match) use (&$count): string {
			$digit = dechex(++$count);
			return $match[1] . str_repeat($digit, intdiv(32, strlen($digit))) . $match[2];
		}, $store->read()));
		return SavedCandidate::fromDocument($store->document())->text;
	} finally {
		goldenRemove($dir);
	}
}

$root = __DIR__ . '/fixtures/pf-golden';
$manifest = json_decode((string)file_get_contents($root . '/manifest.json'), true, 512, JSON_THROW_ON_ERROR);
$files = array_map('basename', glob($root . '/*.conf') ?: []);
$named = array_column($manifest['variants'], 'file');
sort($files);
sort($named);
goldenCheck($files === $named && count($named) === count(array_unique($named)), 'The manifest and the corpus files differ.');
foreach ($manifest['variants'] as $variant) {
	$expected = (string)file_get_contents($root . '/' . $variant['file']);
	goldenCheck($expected !== '' && str_ends_with($expected, "\n"), $variant['file'] . ' is empty or unterminated.');
	if ($variant['configuration_xml'] !== null) {
		$text = goldenText($variant['configuration_xml']);
	} else {
		$text = SavedCandidate::fromInput(str_repeat('a', 64), str_repeat('b', 64), $variant['input'])->text;
	}
	goldenCheck($text === $expected, $variant['file'] . ' no longer matches the compiler output.');
}
echo count($manifest['variants']) . " default-policy golden variants match the compiler.\n";
