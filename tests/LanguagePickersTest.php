<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiIdentity;
use FreeSense\Config\{ConfigurationDocument,ConfigurationStore};
use FreeSense\Http\Accounts\AppearanceForm;
use FreeSense\Http\LanguageView;
use FreeSense\Http\System\{GeneralSetupForm,GeneralSetupPage};
use FreeSense\Language\{Catalogue,Catalogues,LanguageChoice};
use FreeSense\System\{DnsGatewayCatalog,GeneralSettings,GeneralSettingsEditor};
use FreeSense\Validation\InvalidField;
use FreeSense\Web\AccountAppearance;

/*
 * The language pickers (System > General Setup, Account > Appearance) offer the languages found in the installed
 * catalogue files (phase 3 of planning/language-system.md): a language file added to a directory appears in both pickers,
 * and is accepted when saved, without a change to the code. English is always there.
 */
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function pickerCheck(bool $ok, string $message): void { if (!$ok) throw new RuntimeException($message); }

$root = realpath(sys_get_temp_dir()) . '/fs-pickers-' . bin2hex(random_bytes(6));
$lang = "$root/lang";
$config = "$root/config";
mkdir("$lang/core", 0700, true);
mkdir($config, 0700);
$file = static function (string $owner, string $code, string $native, array $extra = [], array $entries = ['Save' => 'x']) use ($lang): void {
	@mkdir("$lang/$owner", 0700, true);
	file_put_contents("$lang/$owner/$code.json", json_encode(['_meta' => ['code' => $code, 'tag' => str_replace('_', '-', $code), 'name' => $native, 'native' => $native,
		'plural' => 'one_other', 'version' => 1] + $extra] + $entries, JSON_THROW_ON_ERROR));
};
$previous = getenv(Catalogues::BASE_VARIABLE);
putenv(Catalogues::BASE_VARIABLE . '=' . $lang);
try {
	// _meta.status: optional, "machine" or "reviewed", nothing else.
	foreach (['machine', 'reviewed'] as $status) {
		$meta = ['code' => 'xx_XX', 'tag' => 'xx', 'name' => 'X', 'native' => 'X', 'plural' => 'one_other', 'version' => 1, 'status' => $status];
		pickerCheck(Catalogue::fromJson(json_encode(['_meta' => $meta]))->meta['status'] === $status, "Status $status was not accepted.");
	}
	foreach (['draft', 1, null] as $bad) {
		try { Catalogue::fromJson(json_encode(['_meta' => ['status' => $bad, 'code' => 'xx_XX', 'tag' => 'xx', 'name' => 'X', 'native' => 'X', 'plural' => 'one_other', 'version' => 1]]));
			throw new RuntimeException('A bad status was accepted.'); } catch (InvalidArgumentException) {}
	}
	pickerCheck(!array_key_exists('status', Catalogue::fromJson(json_encode(['_meta' => ['code' => 'xx_XX', 'tag' => 'xx', 'name' => 'X', 'native' => 'X',
		'plural' => 'one_other', 'version' => 1]]))->meta), 'A file without status must not get one.');

	$store = new ConfigurationStore($config);
	$secret = str_repeat('A', 43);
	$store->save('<freesense format="2.0"><system><user><name>first</name><uid>64</uid><priv>page-all</priv></user></system><restapi><enable/><apitoken><id>000000000001</id>'
		. '<username>first</username><hash>' . hash('sha256', $secret) . '</hash></apitoken></restapi></freesense>');
	$identity = ApiIdentity::authenticate($store->document(), 'Bearer fsk_000000000001_' . $secret, time()) ?? throw new RuntimeException('Fixture owner unavailable.');
	$pickers = static function () use ($identity): array {
		$appearance = (new AppearanceForm())->schema(null, $identity);
		$general = GeneralSetupForm::Save->schema();
		return [$appearance['choiceLabels']['language'], $appearance['fields']['language']['choices'], $general['choiceLabels']['language'], $general['fields']['language']['choices']];
	};

	// No file at all: English only (the system default entry belongs to the account picker).
	[$accountLabels, $accountChoices, $systemLabels, $systemChoices] = $pickers();
	pickerCheck($systemLabels === ['en_US' => 'English'] && $systemChoices === ['en_US'], 'Without files the system picker offers English only.');
	pickerCheck($accountLabels === ['' => 'System default', 'en_US' => 'English'] && $accountChoices === ['', 'en_US'], 'Without files the account picker offers the default and English.');

	// A German file appears in both pickers, with its native name; so do the ones that follow, without a code change.
	$file('core', 'de_DE', 'Deutsch');
	[$accountLabels, , $systemLabels, $systemChoices] = $pickers();
	pickerCheck($systemLabels === ['en_US' => 'English', 'de_DE' => 'Deutsch'] && $systemChoices === ['en_US', 'de_DE'], 'German is missing from the system picker.');
	pickerCheck($accountLabels === ['' => 'System default', 'en_US' => 'English', 'de_DE' => 'Deutsch'], 'German is missing from the account picker.');
	$file('core', 'fr_FR', 'Français', ['status' => 'machine']);
	$file('core', 'ja_JP', '日本語');
	$file('somepackage', 'es_ES', 'Español');
	[$accountLabels, $accountChoices, $systemLabels] = $pickers();
	pickerCheck($systemLabels === ['en_US' => 'English', 'de_DE' => 'Deutsch', 'es_ES' => 'Español', 'fr_FR' => 'Français (machine translated)', 'ja_JP' => '日本語'],
		'The test languages are not in the system picker, or a machine translation is not marked: ' . json_encode($systemLabels, JSON_UNESCAPED_UNICODE));
	pickerCheck($accountChoices === ['', ...array_keys($systemLabels)] && array_slice($accountLabels, 1) === $systemLabels, 'The two pickers must offer the same languages.');
	$order = array_keys(AccountAppearance::fields($identity));
	pickerCheck(array_search('language', $order, true) === array_search('start_page', $order, true) - 1, 'The language field moved.');

	// What is saved is exactly what is discovered; English is always accepted.
	$settings = GeneralSettings::fromDocument(ConfigurationDocument::parse('<freesense format="2.0"><system><hostname>fw</hostname><domain>lab.example</domain></system></freesense>'));
	$editor = new GeneralSettingsEditor();
	$record = $settings->record();
	foreach (['en_US', 'de_DE', 'fr_FR', 'es_ES', 'ja_JP'] as $code) {
		pickerCheck($editor->validated(['language' => $code] + $record, $settings, new DnsGatewayCatalog())->language === $code, "$code must be accepted.");
	}
	foreach (['it_IT', '', 'de-DE', '../de_DE', 'xx_XX'] as $code) {
		try { $editor->validated(['language' => $code] + $record, $settings, new DnsGatewayCatalog()); throw new RuntimeException("$code was accepted."); }
		catch (InvalidField $error) { pickerCheck($error->field === 'language', 'Wrong field.'); }
	}
	$appearance = new AccountAppearance($config, $identity);
	foreach (['fr_FR', 'ja_JP', 'en_US', ''] as $code) {
		pickerCheck($appearance->change($appearance->read()['revision'], ['language' => $code])['language'] === $code, "The account language $code was refused.");
	}
	try { $appearance->change($appearance->read()['revision'], ['language' => 'it_IT']); throw new RuntimeException('An undiscovered language was accepted.'); }
	catch (InvalidField $error) { pickerCheck($error->field === 'language', 'Wrong field for an undiscovered account language.'); }

	$dom = static function (string $xml): DOMDocument { $document = new DOMDocument(); $document->loadXML($xml); return $document; };
	// LanguageChoice, LanguageView and the system language use the same list.
	$catalogues = new Catalogues();
	pickerCheck(array_keys($catalogues->available()) === ['en_US', 'de_DE', 'es_ES', 'fr_FR', 'ja_JP'], 'Discovery order: ' . implode(',', array_keys($catalogues->available())));
	pickerCheck((new LanguageChoice(array_keys($catalogues->available())))->choose('ja_JP') === 'ja_JP', 'LanguageChoice did not take a discovered language.');
	foreach (['fr_FR', 'ja_JP', 'es_ES'] as $code) {
		$document = $dom("<freesense><system><language>$code</language></system></freesense>");
		pickerCheck(AccountAppearance::systemLanguage($document) === $code, "The system language $code was not taken.");
	}
	pickerCheck(AccountAppearance::systemLanguage($dom('<freesense><system><language>it_IT</language></system></freesense>')) === 'en_US', 'An unknown system language must fall back to English.');
	$view = LanguageView::read($catalogues, $config, $store->document(), $identity, ['lang' => 'ja_JP'], [])->packet();
	pickerCheck($view['body']['data']['meta']['native'] === '日本語', 'LanguageView does not serve a discovered language.');

	// A saved language that is not installed any more: the page still works and shows English.
	$appearance->change($appearance->read()['revision'], ['language' => 'ja_JP']);
	unlink("$lang/core/ja_JP.json");
	pickerCheck($appearance->read()['language'] === '', 'A removed account language must read as the system default.');
	$page = (new GeneralSetupPage())->read($store, ConfigurationDocument::parse('<freesense format="2.0"><system><hostname>fw</hostname><domain>lab.example</domain><language>ja_JP</language></system></freesense>'), '/system/general')->packet();
	pickerCheck($page['body']['data']['language'] === 'en_US', 'A removed system language must show as English.');
	$page = (new GeneralSetupPage())->read($store, ConfigurationDocument::parse('<freesense format="2.0"><system><hostname>fw</hostname><domain>lab.example</domain><language>de_DE</language></system></freesense>'), '/system/general')->packet();
	pickerCheck($page['body']['data']['language'] === 'de_DE', 'An installed language must show as it is.');
} finally {
	putenv(Catalogues::BASE_VARIABLE . ($previous === false ? '' : '=' . $previous));
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $item) {
		$item->isDir() ? @rmdir($item->getPathname()) : @unlink($item->getPathname());
	}
	@rmdir($root);
}
echo "Language pickers passed.\n";
