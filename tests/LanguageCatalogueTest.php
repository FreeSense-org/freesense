<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Language\Catalogue;

/*
 * Every language file of the workspace (lang/core and the lang directory of each Optional Package): valid JSON without
 * duplicate names, the _meta fields, placeholders of a value equal to those of its key, well-formed plural objects, and
 * a package file that belongs to an existing package. tools/lang.py check enforces the same rules and the coverage of the
 * code; this test keeps the PHP loader (Catalogue) and the files in agreement.
 */
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

// The System component (its checkout or the staged copy) and, when the sibling Optional Packages are present, their files.
$system = dirname(__DIR__);
$workspace = dirname(__DIR__, 2);
$files = [...(glob("$system/src/usr/local/share/FreeSense/lang/*/*.json") ?: []),
	...(glob("$workspace/freesense-packages/*/FreeSense-pkg-*/files/usr/local/share/FreeSense/lang/*/*.json") ?: [])];
$problems = [];
$fail = static function (string $file, string $text) use (&$problems, $workspace): void {
	$problems[] = substr($file, strlen($workspace) + 1) . ': ' . $text;
};
// A component checkout without its sibling packages still has the core files.
if (count($files) < 3) {
	$problems[] = 'Too few language files found: ' . count($files);
}
$statuses = ['machine', 'reviewed'];
$forms = ['zero', 'one', 'two', 'few', 'many', 'other'];
$tags = [];
foreach ($files as $file) {
	$code = basename($file, '.json');
	$owner = basename(dirname($file));
	$text = (string)file_get_contents($file);

	// Strict JSON: the loader refuses a bad file; duplicate names cannot be seen after decoding, so count the entry lines.
	try {
		$catalogue = Catalogue::fromFile($file);
	} catch (InvalidArgumentException $error) {
		$fail($file, 'is refused by the loader: ' . $error->getMessage());
		continue;
	}
	$raw = json_decode($text, true, flags: JSON_THROW_ON_ERROR);
	preg_match_all('/^\t("(?:[^"\\\\]|\\\\.)*")\s*:/m', $text, $names);
	if (count($names[1]) !== count($raw) || count(array_unique($names[1])) !== count($names[1])) {
		$fail($file, 'has a duplicate key');
	}

	// _meta: the seven fields, file name = code, tag = code with a hyphen.
	$meta = $catalogue->meta;
	foreach (['code', 'tag', 'name', 'native', 'plural', 'version'] as $field) {
		if (!isset($meta[$field]) || $meta[$field] === '') {
			$fail($file, "_meta.$field is missing");
		}
	}
	if (($meta['code'] ?? '') !== $code) {
		$fail($file, '_meta.code differs from the file name');
	}
	if (($meta['tag'] ?? '') !== str_replace('_', '-', $code)) {
		$fail($file, '_meta.tag is not the code with a hyphen');
	}
	if (!in_array($meta['plural'] ?? '', ['one_other', 'other', 'french', 'slavic'], true) || ($meta['version'] ?? 0) !== 1) {
		$fail($file, '_meta.plural or _meta.version is not valid');
	}
	if ($code !== 'en_US' && !in_array($meta['status'] ?? null, [...$statuses, null], true)) {
		$fail($file, '_meta.status must be machine or reviewed');
	}
	// The same language means the same tag and plural rule in every owner's file.
	$tags[$code][json_encode([$meta['tag'] ?? '', $meta['plural'] ?? ''])] = true;

	// Entries: placeholders of every value equal those of its key (a plural form for one item may leave {count} out).
	foreach ($catalogue->entries as $key => $value) {
		$key = (string)$key;
		$expected = Catalogue::placeholders($key);
		if (is_array($value)) {
			if (!isset($value['other']) || array_diff(array_keys($value), $forms) !== []) {
				$fail($file, "plural object of '$key' is not well-formed");
				continue;
			}
		}
		foreach (is_array($value) ? $value : ['' => $value] as $form => $translation) {
			if (!is_string($translation) || $translation === '') {
				$fail($file, "empty value for '$key'");
				continue;
			}
			$found = Catalogue::placeholders($translation);
			if ($found !== $expected && !($form !== '' && $form !== 'other' && $found === array_values(array_diff($expected, ['count'])))) {
				$fail($file, "placeholders differ for '$key'");
			}
		}
	}

	// A package file belongs to an existing package: its port directory, with the package id as the owner directory.
	if (preg_match('~/FreeSense-pkg-([^/]+)/files/usr/local/share/FreeSense/lang/([^/]+)/~', $file, $port) === 1) {
		$id = strtolower(str_replace('_', '-', $port[1]));
		if ($owner !== $id) {
			$fail($file, "belongs in the lang directory $id");
		}
		$root = substr($file, 0, strpos($file, '/files/'));
		if (!is_file("$root/Makefile") || !is_dir("$root/files/usr/local/share/FreeSense/web-packages")) {
			$fail($file, 'is not part of an Optional Package port with a web-packages manifest');
		}
	} elseif ($owner !== 'core') {
		$fail($file, 'is in an owner directory that is neither core nor a package');
	}
}
foreach ($tags as $code => $variants) {
	if (count($variants) !== 1) {
		$problems[] = "$code: the files of the owners disagree on tag or plural rule";
	}
}
if ($problems !== []) {
	fwrite(STDERR, count($problems) . " language catalogue problems:\n" . implode("\n", array_slice($problems, 0, 40)) . "\n");
	exit(1);
}
echo "Language catalogue tests passed.\n";
