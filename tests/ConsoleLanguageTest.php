<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Console\ConsoleLanguage;
use FreeSense\Language\Catalogues;

/*
 * The console language is the system language read when the console starts: an installed language, else English, English
 * when the configuration cannot be read. The terminal decides between UTF-8 and ASCII. Boot and startup never load the
 * language code.
 */
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function languageCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

function languageFile(string $directory, string $code, string $native, array $entries): void {
	@mkdir($directory, 0700, true);
	$meta = ['code' => $code, 'tag' => str_replace('_', '-', $code), 'name' => $native, 'native' => $native, 'plural' => 'one_other', 'version' => 1];
	file_put_contents("$directory/$code.json", json_encode(['_meta' => $meta] + $entries, JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR));
}

function removeTree(string $path): void {
	foreach (glob("$path/*") ?: [] as $entry) {
		is_dir($entry) ? removeTree($entry) : unlink($entry);
	}
	@rmdir($path);
}

$root = rtrim(sys_get_temp_dir(), '/') . '/fs-console-language-' . bin2hex(random_bytes(5));
mkdir($root, 0700);
try {
	$lang = "$root/lang";
	languageFile("$lang/core", 'de_DE', 'Deutsch', ['Cancelled.' => 'Abgebrochen.', 'Appliance overview' => 'Geräteübersicht']);
	languageFile("$lang/core", 'da_DK', 'Dansk', ['Cancelled.' => 'Annulleret.', 'Appliance overview' => 'Enhedsoversigt']);
	$language = new ConsoleLanguage(new Catalogues($lang));

	$store = static function (string $name, ?string $xml) use ($root): ConfigurationStore {
		$dir = "$root/$name";
		mkdir($dir, 0700);
		$configuration = new ConfigurationStore($dir);
		if ($xml !== null) {
			file_put_contents("$dir/config.xml", $xml);
		}
		return $configuration;
	};
	$withLanguage = static fn(string $code): string => '<freesense format="2.0"><system><hostname>fw</hostname><language>' . $code . '</language></system></freesense>';

	// The system language, when it is installed.
	$german = $store('de', $withLanguage('de_DE'));
	languageCheck($language->code($german->document()) === 'de_DE', 'The system language is used.');
	languageCheck($language->text($german, false)->t('Cancelled.') === 'Abgebrochen.', 'The console speaks German.');
	languageCheck($language->text($german->document(), false)->t('Appliance overview') === 'Geräteübersicht', 'A document works as the source too.');
	languageCheck($language->text($store('da', $withLanguage('da_DK')), false)->t('Cancelled.') === 'Annulleret.', 'The console speaks Danish.');
	languageCheck($language->text($german, true)->t('Appliance overview') === 'Geraeteuebersicht', 'ASCII terminals get transliterated text.');

	// Unknown, malformed, empty or missing: English.
	foreach (['fr_FR' => 'not installed', 'xx' => 'malformed', '../etc' => 'path', '' => 'empty', 'EN_us' => 'wrong case'] as $code => $why) {
		$other = $store('x' . bin2hex(random_bytes(3)), $withLanguage((string)$code));
		languageCheck($language->code($other->document()) === 'en_US' && $language->text($other, false)->t('Cancelled.') === 'Cancelled.', "A $why language is English.");
	}
	$none = $store('none', '<freesense format="2.0"><system><hostname>fw</hostname></system></freesense>');
	languageCheck($language->code($none->document()) === 'en_US', 'No language setting is English.');
	languageCheck($language->text($store('en', $withLanguage('en_US')), false)->t('Cancelled.') === 'Cancelled.', 'English stays English.');

	// An unreadable configuration is English, and so is no configuration at all.
	$broken = $store('broken', '<freesense format="2.0"><system>');
	languageCheck($language->text($broken, false)->t('Cancelled.') === 'Cancelled.' && $language->code(null) === 'en_US', 'A broken configuration is English.');
	languageCheck($language->text($store('empty', null), false)->t('Cancelled.') === 'Cancelled.', 'A missing configuration is English.');
	languageCheck($language->text(null, false)->t('Cancelled.') === 'Cancelled.', 'No source is English.');

	// The language is read when the console starts and kept for the process: a later change is for the next start.
	$changing = $store('changing', $withLanguage('de_DE'));
	$started = $language->text($changing, false);
	file_put_contents("$root/changing/config.xml", $withLanguage('da_DK'));
	languageCheck($started->t('Cancelled.') === 'Abgebrochen.' && $language->text($changing, false)->t('Cancelled.') === 'Annulleret.', 'The text of a running console does not change; the next start reads the new language.');

	// A language file that is not valid is not offered; the console stays English.
	file_put_contents("$lang/core/de_DE.json", '{"_meta": 1}');
	languageCheck($language->text($german, false)->t('Cancelled.') === 'Cancelled.', 'A damaged language file leaves English.');
} finally {
	removeTree($root);
}

// The terminal: the video console always draws UTF-8; a serial line with a basic TERM and a non-UTF-8 locale gets ASCII.
$matrix = [
	['vt100', true, [], false, 'video console (vt) with the TERM of its ttys entry'],
	['vt100', false, [], true, 'serial console with TERM vt100 (the ttys entry)'],
	['xterm', false, [], false, 'xterm terminal, no locale named'],
	['xterm', false, ['LANG' => 'en_US.UTF-8'], false, 'xterm with a UTF-8 locale'],
	['xterm', false, ['LANG' => 'de_DE.utf8'], false, 'utf8 spelling'],
	['xterm', false, ['LANG' => 'de_DE.ISO8859-1'], true, 'xterm with a Latin-1 locale'],
	['xterm', false, ['LANG' => 'C'], true, 'xterm with the C locale'],
	['xterm', false, ['LC_ALL' => 'POSIX', 'LANG' => 'en_US.UTF-8'], true, 'LC_ALL wins over LANG'],
	['xterm', false, ['LC_ALL' => '', 'LC_CTYPE' => 'en_US.UTF-8', 'LANG' => 'C'], false, 'an empty LC_ALL is skipped, LC_CTYPE wins over LANG'],
	['linux', false, [], false, 'linux terminal'],
	['dumb', false, ['LANG' => 'en_US.UTF-8'], true, 'a dumb terminal'],
	['', false, [], true, 'no TERM'],
	['vt100', true, ['FREESENSE_CONSOLE_ASCII' => '1'], true, 'the override forces ASCII on the video console'],
	['vt100', false, ['FREESENSE_CONSOLE_ASCII' => '0'], false, 'the override allows UTF-8 on a basic serial terminal'],
	['xterm', false, ['FREESENSE_CONSOLE_ASCII' => '1', 'LANG' => 'en_US.UTF-8'], true, 'the override wins over a UTF-8 locale'],
	['xterm', false, ['FREESENSE_CONSOLE_ASCII' => '', 'LANG' => 'C'], true, 'an empty override is ignored'],
	['vt100', false, ['FREESENSE_CONSOLE_ASCII' => 'yes'], true, 'any other value is ignored'],
	['xterm', false, ['FREESENSE_CONSOLE_ASCII' => false, 'LANG' => false], false, 'unset variables (getenv gives false)'],
];
foreach ($matrix as [$term, $video, $environment, $expected, $name]) {
	languageCheck(ConsoleLanguage::asciiOnly($term, $video, $environment) === $expected, "Terminal decision: $name.");
}

// Boot and startup stay English and must not load the language code: no reference in their sources, and no class loaded when they run.
$source = dirname(__DIR__) . '/src/usr/local';
$boot = [$source . '/FreeSense/lib/Console/BootProgress.php', $source . '/FreeSense/boot/startup.php', $source . '/FreeSense/boot/rc'];
foreach (glob($source . '/FreeSense/lib/Installer/*.php') ?: [] as $file) {
	$boot[] = $file;
}
foreach (glob($source . '/FreeSense/lib/Tui/*.php') ?: [] as $file) {
	// The terminal drawing code is shared with the installer: layout only, no text of its own.
	$boot[] = $file;
}
$boot[] = $source . '/sbin/freesense-install';
foreach ($boot as $file) {
	languageCheck(is_file($file), "Boot file exists: $file");
	$text = (string)file_get_contents($file);
	languageCheck(preg_match('/Language\\\\|ConsoleText|ConsoleLanguage|Translator|Catalogues|\/lang\//', $text) !== 1, basename($file) . ' does not refer to the language code.');
}
$script = 'require ' . var_export($source . '/FreeSense/autoload.php', true) . ';'
	. '$boot = new FreeSense\Console\BootProgress(); $boot->observe("Mounting local filesystems:."); $boot->observe("FreeSense configuration ready."); $boot->summary();'
	. 'echo json_encode(array_values(array_filter(array_merge(get_declared_classes(), get_declared_interfaces()), static fn(string $name): bool => str_starts_with($name, "FreeSense\\\\Language\\\\")'
	. ' || in_array($name, ["FreeSense\\\\Console\\\\ConsoleText", "FreeSense\\\\Console\\\\ConsoleLanguage"], true))));';
$process = proc_open([PHP_BINARY, '-r', $script], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
$loaded = stream_get_contents($pipes[1]);
$errors = stream_get_contents($pipes[2]);
proc_close($process);
languageCheck($loaded === '[]' && $errors === '', 'Running BootProgress loads no language class: ' . $loaded . $errors);
echo "Console language: system language, English fallback, terminal decision, boot never loads the language code.\n";
