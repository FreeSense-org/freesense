<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/*
 * The 1.2 importer and the interface devices write English sentences (console and CLI show them as they are). The WebUI
 * translates them by their message ids: German catalogue keys with {placeholders}. Every piece of wording in those
 * sources has to be part of a catalogue key, and the sample lines of fixtures/import-german-lines.json have to match one
 * (tests/web/test_configuration_import.py translates them in the browser).
 */
$root = dirname(__DIR__) . '/src/usr/local';
preg_match_all('/^\s*("(?:[^"\\\\]|\\\\.)*"|\'(?:[^\'\\\\]|\\\\.)*\')\s*:/m', file_get_contents("$root/www/assets/locales/de.js"), $found);
$keys = array_map(static fn(string $key): string => stripcslashes(substr($key, 1, -1)), $found[1]);

$sources = [...array_filter(glob("$root/FreeSense/lib/Config/Import/*.php"), static fn(string $file): bool => basename($file) !== 'ImportedConfiguration.php'), "$root/FreeSense/lib/Config/ConfigurationImporter12.php",
	...glob("$root/FreeSense/lib/Network/Devices/*.php")];
$missing = [];
foreach ($sources as $source) {
	foreach (PhpToken::tokenize(file_get_contents($source)) as $token) {
		if ($token->is(T_CONSTANT_ENCAPSED_STRING)) {
			$quote = $token->text[0];
			$text = substr($token->text, 1, -1);
			$text = $quote === "'" ? str_replace(["\\'", '\\\\'], ["'", '\\'], $text) : stripcslashes($text);
		} elseif ($token->is(T_ENCAPSED_AND_WHITESPACE)) {
			$text = stripcslashes($token->text);
		} else {
			continue;
		}
		// Wording has at least two words; patterns, paths, XML and XPath do not.
		$text = trim($text);
		if (in_array($text, ['keep state', 'sloppy state', 'synproxy state', 'modulate state'], true) || str_contains($text, "\n") || preg_match('/[A-Za-z]{2,},? +[A-Za-z"(]/', $text) !== 1 || preg_match('#^[/<\\\\\#]|\\\\[AzbdsS]|\[@|::|/\*#', $text) === 1) continue;
		if (!array_any($keys, static fn(string $key): bool => str_contains($key, $text))) $missing[basename($source) . ': ' . $text] = true;
	}
}

if ($missing !== []) {
	fwrite(STDERR, count($missing) . " texts have no German message:\n" . implode("\n", array_keys($missing)) . "\n");
	exit(1);
}
echo "German import and device messages passed.\n";
