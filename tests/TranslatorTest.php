<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Language\{Catalogue,Translator};

/* Text, placeholders and plural forms of the translator, and its plural rule table. */
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function translatorCheck(bool $ok, string $message): void { if (!$ok) throw new RuntimeException($message); }

$german = new Translator([
	'Save' => 'Speichern',
	'Hello {name}' => 'Hallo {name}',
	'{a} of {b}' => '{b} von {a}',
	'{count} entries' => ['one' => '{count} Eintrag', 'other' => '{count} Einträge'],
	'{count} of {total} online' => ['one' => '{count} von {total} online', 'other' => '{count} von {total} online'],
], 'one_other');

translatorCheck($german->text('Save') === 'Speichern', 'A known text was not translated.');
translatorCheck($german->text('Unknown text') === 'Unknown text', 'An unknown text is its own translation.');
translatorCheck($german->text('Unknown {name}', ['name' => 'x']) === 'Unknown x', 'Placeholders of an untranslated text were not filled.');
translatorCheck($german->text('Hello {name}', ['name' => 'Ann']) === 'Hallo Ann', 'A placeholder was not filled.');
translatorCheck($german->text('{a} of {b}', ['a' => 1, 'b' => 2.5]) === '2.5 von 1', 'Placeholders must follow the translation order.');
translatorCheck($german->text('Hello {name}') === 'Hallo {name}', 'A missing value must leave the placeholder.');
translatorCheck($german->text('Hello {name}', ['name' => '<b>&"x"</b>']) === 'Hallo <b>&"x"</b>', 'Values are inserted as they are, never escaped or interpreted.');
translatorCheck($german->text('Hello {name}', ['name' => '{name}']) === 'Hallo {name}', 'A value is not expanded again.');
translatorCheck($german->text('Hello {name}', ['name' => ['x']]) === 'Hallo {name}', 'A non-scalar value must be ignored.');
translatorCheck($german->text('{count} entries', ['count' => 3]) === '3 Einträge', 'text() of a plural entry uses the other form.');

translatorCheck($german->plural('{count} entries', 1) === '1 Eintrag', 'One.');
translatorCheck($german->plural('{count} entries', 0) === '0 Einträge', 'Zero is other in German.');
translatorCheck($german->plural('{count} entries', 2) === '2 Einträge' && $german->plural('{count} entries', 21) === '21 Einträge', 'Other.');
translatorCheck($german->plural('{count} entries', 1.0) === '1 Eintrag' && $german->plural('{count} entries', 1.5) === '1.5 Einträge', 'A fraction is other.');
translatorCheck($german->plural('{count} of {total} online', 1, ['total' => 4]) === '1 von 4 online', 'Extra values.');
translatorCheck($german->plural('{count} entries', 5, ['count' => 'fünf']) === 'fünf Einträge', 'An explicit count text wins.');
translatorCheck($german->plural('{count} files', 1) === '1 files' && $german->plural('Save', 3) === 'Speichern', 'An unknown plural key and a plain entry stay as they are.');

$english = new Translator();
translatorCheck($english->text('Save') === 'Save' && $english->plural('{count} entries', 1) === '1 entries', 'English has no catalogue.');

// Rule table.
$expected = [
	'one_other' => [[0, 'other'], [1, 'one'], [2, 'other'], [1.5, 'other'], [-1, 'one'], [11, 'other']],
	'other' => [[0, 'other'], [1, 'other'], [5, 'other']],
	'french' => [[0, 'one'], [1, 'one'], [1.5, 'one'], [2, 'other'], [100, 'other']],
	'slavic' => [[0, 'many'], [1, 'one'], [2, 'few'], [4, 'few'], [5, 'many'], [11, 'many'], [12, 'many'], [14, 'many'], [21, 'one'], [22, 'few'],
		[25, 'many'], [101, 'one'], [111, 'many'], [112, 'many'], [1.5, 'other']],
];
translatorCheck(array_keys($expected) === Translator::RULES, 'Every rule has expectations.');
foreach ($expected as $rule => $cases) {
	foreach ($cases as [$count, $category]) {
		translatorCheck(Translator::category($rule, $count) === $category, "Rule $rule, count $count must be $category, was " . Translator::category($rule, $count) . '.');
	}
}
$russian = new Translator(['{count} files' => ['one' => '{count} файл', 'few' => '{count} файла', 'many' => '{count} файлов', 'other' => '{count} файла']], 'slavic');
translatorCheck($russian->plural('{count} files', 21) === '21 файл' && $russian->plural('{count} files', 3) === '3 файла' && $russian->plural('{count} files', 7) === '7 файлов', 'Slavic forms.');
$partial = new Translator(['{count} files' => ['other' => '{count} Dateien']], 'slavic');
translatorCheck($partial->plural('{count} files', 21) === '21 Dateien', 'A missing form falls back to other.');
try { new Translator([], 'klingon'); throw new RuntimeException('An unknown rule was accepted.'); } catch (InvalidArgumentException) {}

$catalogue = Catalogue::fromJson('{"_meta":{"code":"de_DE","tag":"de-DE","name":"German","native":"Deutsch","plural":"one_other","version":1},"Save":"Speichern"}');
translatorCheck(Translator::fromCatalogue($catalogue)->text('Save') === 'Speichern', 'fromCatalogue.');
echo "Translator: text, placeholders, plural forms and rule table are correct.\n";
