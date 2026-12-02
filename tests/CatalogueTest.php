<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Language\Catalogue;

/* One language file: the valid shapes and each rule that refuses a file. */
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function catalogueCheck(bool $ok, string $message): void { if (!$ok) throw new RuntimeException($message); }
const CATALOGUE_META = '"_meta":{"code":"de_DE","tag":"de-DE","name":"German","native":"Deutsch","plural":"one_other","version":1}';
function catalogueFile(string $entries = '', string $meta = CATALOGUE_META): string { return '{' . $meta . ($entries === '' ? '' : ',' . $entries) . '}'; }
function catalogueRefused(string $json, string $why): void {
	try { Catalogue::fromJson($json); } catch (InvalidArgumentException) { return; }
	throw new RuntimeException("Accepted: $why");
}

$valid = Catalogue::fromJson(catalogueFile('"Save":"Speichern","Hello {name}":"Hallo {name}","{count} items":{"one":"{count} Eintrag","other":"{count} Einträge"},"404":"Nicht gefunden","{a} and {b}":"{b} und {a}"'));
catalogueCheck($valid->meta === ['code' => 'de_DE', 'tag' => 'de-DE', 'name' => 'German', 'native' => 'Deutsch', 'plural' => 'one_other', 'version' => 1], 'Meta changed.');
catalogueCheck(count($valid->entries) === 5 && $valid->entries['Save'] === 'Speichern' && $valid->entries['{count} items']['one'] === '{count} Eintrag', 'Entries changed.');
catalogueCheck($valid->entries['404'] === 'Nicht gefunden' && $valid->entries['{a} and {b}'] === '{b} und {a}', 'A numeric key or reordered placeholders were mishandled.');
catalogueCheck(Catalogue::fromJson(catalogueFile())->entries === [], 'A file without entries is valid.');

catalogueRefused("\xEF\xBB\xBF" . catalogueFile(), 'a byte order mark');
catalogueRefused(catalogueFile('"Save":"Sp' . "\xE9" . 'ichern"'), 'invalid UTF-8');
catalogueRefused('{"_meta":', 'truncated JSON');
catalogueRefused('[]', 'a list');
catalogueRefused('"text"', 'a string');
catalogueRefused(catalogueFile('"Save":"A","Save":"B"'), 'a duplicate key');
catalogueRefused('{"Save":"Speichern"}', 'no _meta');
catalogueRefused(catalogueFile('', '"_meta":[]'), '_meta as a list');
catalogueRefused(catalogueFile('', '"_meta":{"code":"de_DE","tag":"de-DE","name":"German","native":"Deutsch","plural":"one_other"}'), 'a _meta without a version');
$metaWith = static fn(string $name, string $value): string => preg_replace('/"' . $name . '":("[^"]*"|\d+)/', '"' . $name . '":' . $value, CATALOGUE_META);
foreach ([['code', '"de"'], ['code', '"de-DE"'], ['code', '"DE_de"'], ['code', '5'], ['tag', '"de_DE"'], ['tag', '""'], ['tag', '"de-"'],
	['name', '""'], ['name', '"' . str_repeat('x', 65) . '"'], ['name', '"a\u0000b"'], ['native', '7'], ['plural', '"many_few"'], ['plural', '""'],
	['version', '2'], ['version', '"1"'], ['version', '1.5'], ['version', 'true']] as [$name, $value]) {
	catalogueRefused(catalogueFile('', $metaWith($name, $value)), "_meta.$name = $value");
}
catalogueRefused(catalogueFile('', substr(CATALOGUE_META, 0, -1) . ',"extra":1}'), 'an extra _meta field');
catalogueRefused(catalogueFile('"":"x"'), 'an empty key');
catalogueRefused(catalogueFile('"' . str_repeat('k', 2001) . '":"x"'), 'a key over the limit');
catalogueRefused(catalogueFile('"Sa\u0001ve":"x"'), 'a control character in a key');
catalogueRefused(catalogueFile('"Save":"Spei\nchern"'), 'a newline in a value');
catalogueRefused(catalogueFile('"Save":"Spei\u007fchern"'), 'DEL in a value');
catalogueRefused(catalogueFile('"Save":""'), 'an empty value');
catalogueRefused(catalogueFile('"Save":"' . str_repeat('v', 8001) . '"'), 'a value over the limit');
foreach (['5', 'true', 'null', '["a"]', '{}', '{"one":"x"}', '{"other":"x","several":"y"}', '{"other":5}', '{"other":{"a":"b"}}'] as $value) {
	catalogueRefused(catalogueFile('"Save":' . $value), "value $value");
}
// Placeholder parity with the English key.
foreach ([['Hello {name}', 'Hallo'], ['Hello', 'Hallo {name}'], ['Hello {name}', 'Hallo {user}'], ['Hello {name}', 'Hallo {name} {extra}'],
	['{a} and {b}', '{a} und'], ['Hello {name}', 'Hallo {Name}']] as [$english, $german]) {
	catalogueRefused(catalogueFile(json_encode($english) . ':' . json_encode($german)), "placeholders $english / $german");
}
catalogueRefused(catalogueFile('"{count} items":{"one":"{count} Eintrag","other":"Einträge"}'), 'a plural form without the placeholder');
catalogueCheck(Catalogue::fromJson(catalogueFile('"Every {count} minutes":{"one":"Jede Minute","other":"Alle {count} Minuten"}'))->entries['Every {count} minutes']['one'] === 'Jede Minute', 'A form for one item may leave {count} out.');
catalogueRefused(catalogueFile('"Every {count} minutes":"Jede Minute"'), 'a plain translation without the placeholder');
catalogueRefused(catalogueFile('"{count} items":{"one":"{n} Eintrag","other":"{count} Einträge"}'), 'a plural form with another placeholder');
catalogueCheck(Catalogue::placeholders('{b} {a} {b}') === ['a', 'b'], 'Placeholders are a sorted set.');

// Size and entry caps.
catalogueRefused(catalogueFile('"Save":"' . str_repeat('v', Catalogue::MAX_BYTES) . '"'), 'a file over 2 MiB');
$many = [];
for ($index = 0; $index <= Catalogue::MAX_ENTRIES; ++$index) $many[] = '"k' . $index . '":"v"';
catalogueRefused(catalogueFile(implode(',', $many)), 'more entries than the cap');
catalogueCheck(count(Catalogue::fromJson(catalogueFile(implode(',', array_slice($many, 0, Catalogue::MAX_ENTRIES))))->entries) === Catalogue::MAX_ENTRIES, 'The entry cap itself is allowed.');

// Files.
$directory = realpath(sys_get_temp_dir()) . '/fs-catalogue-' . bin2hex(random_bytes(6));
mkdir($directory, 0700);
try {
	file_put_contents("$directory/ok.json", catalogueFile('"Save":"Speichern"'));
	catalogueCheck(Catalogue::fromFile("$directory/ok.json")->entries === ['Save' => 'Speichern'], 'A valid file did not load.');
	file_put_contents("$directory/big.json", str_repeat(' ', Catalogue::MAX_BYTES + 1));
	foreach (["$directory/big.json", "$directory/missing.json"] as $path) {
		try { Catalogue::fromFile($path); throw new RuntimeException("Accepted file $path."); } catch (InvalidArgumentException) {}
	}
} finally {
	array_map('unlink', glob("$directory/*.json"));
	rmdir($directory);
}
echo "Catalogue: every rule accepts and refuses as specified.\n";
