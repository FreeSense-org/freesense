<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/*
 * The words of the device, virtual IP, URL alias and import pages (built in PHP, so the source scan of tools/lang.py cannot see them)
 * and every message() text of the browser scripts have a German entry in some catalogue (core or an Optional Package).
 */
use FreeSense\Http\Backup\ImportConfigurationForm;
use FreeSense\Http\Firewall\UrlAliasForm;
use FreeSense\Http\Firewall\VirtualIpForm;
use FreeSense\Network\Devices\DeviceCatalog;
use FreeSense\Network\VirtualIp\VirtualIp;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
$root = dirname(__DIR__) . '/src/usr/local';
$german = [];
// Core and every Optional Package catalogue (lang/<owner>/de_DE.json) are read together.
$owners = [...(glob("$root/share/FreeSense/lang/*/de_DE.json") ?: []),
	...(glob(dirname(__DIR__, 2) . '/freesense-packages/*/FreeSense-pkg-*/files/usr/local/share/FreeSense/lang/*/de_DE.json') ?: [])];
foreach ($owners as $owner) {
	foreach (array_keys(json_decode((string)file_get_contents($owner), true, flags: JSON_THROW_ON_ERROR)) as $key) {
		$german[(string)$key] = true;
	}
}
$missing = [];
$need = static function (string $text, string $where) use (&$missing, $german): void {
	if ($text !== '' && preg_match('/[A-Za-z]{2}/', $text) === 1 && !isset($german[$text])) $missing["$where: $text"] = true;
};

foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator("$root/www/assets", FilesystemIterator::SKIP_DOTS)) as $file) {
	if ($file->getExtension() !== 'js' || str_contains($file->getPathname(), 'third-party') || str_contains($file->getPathname(), 'locales')) continue;
	preg_match_all('/(?<![\w.])(?:message|translated)\(\s*\'((?:[^\'\\\\]|\\\\.)*)\'\s*[,)]/', file_get_contents($file->getPathname()), $calls);
	foreach ($calls[1] as $text) $need(stripcslashes($text), $file->getFilename());
}

// The pages the review found in English have no untranslated element text left.
foreach (['diagnostics/configuration-import.js', 'firewall/url-aliases.js', 'firewall/virtual-ips.js'] as $page) {
	$source = file_get_contents("$root/www/assets/$page");
	if (!str_contains($source, "from '../shared/language.js'")) $missing["$page: does not translate"] = true;
	preg_match_all('/(?:\b(?:el|node)\(\'[a-z0-9]+\',\s*|\b(?:card|hint|labeled)\((?:\w+,\s*)?)\'([A-Z][^\']+)\'/', $source, $raw);
	foreach ($raw[1] as $text) $missing["$page: raw text $text"] = true;
}

$fields = static function (array $schema, string $where) use (&$fields, $need): void {
	foreach ($schema as $field) {
		$need((string)($field['label'] ?? ''), $where);
		if (isset($field['items'])) $fields([$field['items']], $where);
		if (isset($field['fields'])) $fields($field['fields'], $where);
	}
};
$doc = new DOMDocument();
$doc->loadXML('<freesense format="2.0"><interfaces><lan><if>em0</if><enable/></lan></interfaces></freesense>');
foreach (DeviceCatalog::kinds() as $key => $kind) {
	foreach ([...$kind->titles(), ...$kind->columns()] as $text) $need($text, $key);
	$fields($kind->schemaFields($doc), $key);
	// The fixed option lists; interface and port names are data.
	foreach ($kind->choices(null, $doc, []) as $name => $pairs) {
		if (in_array($name, ['tag_type', 'proto', 'lacptimeout', 'lagghash', 'mode', 'ipproto'], true)) {
			foreach ($pairs as [, $label]) $need((string)$label, $key);
		}
	}
}
foreach ([...array_values(VirtualIp::MODES), ...array_values(VirtualIp::TYPES)] as $text) $need($text, 'virtual IPs');
foreach ([VirtualIpForm::Create, UrlAliasForm::Save, ImportConfigurationForm::Apply] as $form) {
	$schema = $form->schema();
	$fields(array_diff_key($schema['fields'], ['role' => true]), $form->value);
}
foreach (VirtualIpForm::notices(false, ['addresses' => [['advskew' => 0]], 'devices' => '', 'proxyArp' => ['missing' => true]]) as $text) $need($text, 'apply');

// Fixed refusals the pages show beside a field.
$sources = [...glob("$root/FreeSense/lib/Network/Devices/*.php"), "$root/FreeSense/lib/Network/VirtualIp/VirtualIp.php",
	"$root/FreeSense/lib/Firewall/Aliases/UrlAlias.php", "$root/FreeSense/lib/Http/Backup/ImportConfigurationForm.php"];
foreach ($sources as $source) {
	preg_match_all('/(?:InvalidField\(\'[^\']*\',|InvalidArgumentException\(|FormError\(\d+, \'[a-z_]+\',)\s*\'((?:[^\'\\\\]|\\\\.)*)\'\)/', file_get_contents($source), $thrown);
	foreach ($thrown[1] as $text) {
		if (!str_starts_with($text, 'Unknown device') && !str_starts_with($text, 'Too many device') && $text !== 'The entry is gone.') {
			$need(stripcslashes($text), basename($source));
		}
	}
}

if ($missing !== []) {
	fwrite(STDERR, count($missing) . " German entries are missing:\n" . implode("\n", array_keys($missing)) . "\n");
	exit(1);
}
echo "German catalogue tests passed.\n";
