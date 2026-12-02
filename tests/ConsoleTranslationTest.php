<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Console\ApplianceConsole;
use FreeSense\Console\ConsoleActions;
use FreeSense\Console\ConsoleDashboard;
use FreeSense\Console\ConsoleText;
use FreeSense\Console\FullScreenConsole;
use FreeSense\Language\Catalogues;
use FreeSense\Language\Translator;
use FreeSense\Tui\Keyboard;
use FreeSense\Tui\TextWidth;
use FreeSense\Tui\Theme;

/*
 * The console speaks the system language through the same Translator as the WebUI: English is the key, typed words and
 * commands never change, plurals follow the language, ASCII terminals get transliterated text.
 */
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';

function translated(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

final class TranslationKeys implements Keyboard {
	/** @param list<string> $keys */
	public function __construct(private array $keys) {}
	public function read(): string {
		if ($this->keys === []) throw new RuntimeException('The terminal closed.');
		return array_shift($this->keys);
	}
	public function pending(): bool { return false; }
	public function poll(float $seconds): ?string { return $this->read(); }
}

/** @return list<string> the screen rows after replaying the painted frames */
function translatedRows(array $frames): array {
	$screen = [];
	foreach ($frames as $frame) {
		$parts = preg_split('/\e\[([0-9]+);1H/', (string)$frame, -1, PREG_SPLIT_DELIM_CAPTURE);
		for ($i = 1; $i + 1 < count($parts); $i += 2) {
			$screen[(int)$parts[$i] - 1] = rtrim((string)preg_replace('/\e\[[0-9;?]*[A-Za-z]/', '', $parts[$i + 1]));
		}
	}
	ksort($screen);
	return array_values($screen);
}

$german = new Translator([
	'Actions' => 'Aktionen', 'Appliance overview' => 'Geräteübersicht', 'Network details' => 'Netzwerkdetails', 'Boot history' => 'Startverlauf',
	'Reboot' => 'Neustart', 'Logout' => 'Abmelden', 'Gateway' => 'Gateway', 'No default route' => 'Keine Standardroute', 'Interfaces' => 'Schnittstellen',
	'Up/Down move   0-18 go to   Enter select   N network   B boot   U USB key   R refresh' => 'Auf/Ab bewegen  0-18 springen  Eingabe wählen',
	'Result' => 'Ergebnis', 'Enter continue' => 'Eingabe weiter', 'Enter value' => 'Wert eingeben', 'Please wait' => 'Bitte warten',
	'Type {word} to halt the appliance.' => 'Geben Sie {word} ein, um das Gerät anzuhalten.',
	'Type {reboot} to restart, {reroot} to restart FreeBSD without the firmware, or {single} (needs this console) for a maintenance boot.'
		=> 'Geben Sie {reboot} für einen Neustart ein, {reroot} für FreeBSD ohne die Firmware oder {single} für einen Wartungsstart.',
	'Type {word} to shut down this appliance. Any other input cancels.' => 'Geben Sie {word} ein, um dieses Gerät herunterzufahren. Jede andere Eingabe bricht ab.',
	'Shutdown cancelled.' => 'Das Herunterfahren wurde abgebrochen.', 'Refused: {reason}' => 'Abgelehnt: {reason}',
	'The {service} service is not installed.' => 'Der Dienst {service} ist nicht installiert.',
	'Left out: {count} settings, as confirmed.' => ['one' => 'Ausgelassen: {count} Einstellung.', 'other' => 'Ausgelassen: {count} Einstellungen.'],
	'Appliance on {device}' => 'Gerät auf {device}', 'Müll {x}' => 'Straße {x}',
	'Wrong user name or password.' => 'Falscher Benutzername oder falsches Passwort.',
	'Weight' => 'Größe', 'Cyrillic' => 'Привет', 'Cancelled.' => 'Abgebrochen.',
]);
$danish = new Translator(['Actions' => 'Handlinger', 'Appliance overview' => 'Enhedsoversigt', 'Left out: {count} settings, as confirmed.' =>
	['one' => 'Udeladt: {count} indstilling.', 'other' => 'Udeladt: {count} indstillinger.']]);

// The text helper: English without a translator, translated with one, values never translated, typed words kept.
$english = new ConsoleText();
$de = new ConsoleText($german);
translated($english->t('Actions') === 'Aktionen' ? false : true, 'English stays English.');
translated($english->t('Type {word} to halt the appliance.', ['word' => 'POWER OFF']) === 'Type POWER OFF to halt the appliance.', 'English fills placeholders.');
translated($de->t('Type {word} to halt the appliance.', ['word' => 'POWER OFF']) === 'Geben Sie POWER OFF ein, um das Gerät anzuhalten.', 'German keeps the typed word.');
translated($de->t('Unknown text stays {x}', ['x' => 1]) === 'Unknown text stays 1', 'A text without an entry is its own translation.');
translated($de->t('Appliance on {device}', ['device' => 'em0 {x}']) === 'Gerät auf em0 {x}', 'Values go in as text, placeholders inside values stay.');
translated($de->message('Something else entirely.') === 'Something else entirely.' && $de->message('Refused: no way') === 'Abgelehnt: no way', 'A sentence without entry stays; one with placeholders is matched.');
translated($de->message("Refused: Nope\nShutdown cancelled.") === "Abgelehnt: Nope\nDas Herunterfahren wurde abgebrochen.", 'Server sentences are translated line by line: ' . $de->message("Refused: Nope\nShutdown cancelled."));
translated($english->message('anything') === 'anything', 'English message() is the text itself.');

// Plural: the language's rule decides; English singular comes from the call.
$one = 'Left out: {count} setting, as confirmed.';
$many = 'Left out: {count} settings, as confirmed.';
translated($english->plural($many, 1, [], $one) === 'Left out: 1 setting, as confirmed.' && $english->plural($many, 3, [], $one) === 'Left out: 3 settings, as confirmed.'
	&& $english->plural($many, 0, [], $one) === 'Left out: 0 settings, as confirmed.', 'English plural.');
translated($de->plural($many, 1, [], $one) === 'Ausgelassen: 1 Einstellung.' && $de->plural($many, 2, [], $one) === 'Ausgelassen: 2 Einstellungen.', 'German plural.');
translated((new ConsoleText($danish))->plural($many, 1, [], $one) === 'Udeladt: 1 indstilling.' && (new ConsoleText($danish))->plural($many, 5) === 'Udeladt: 5 indstillinger.', 'Danish plural.');
translated($de->plural('{count} unknown things', 4) === '4 unknown things', 'A plural without an entry shows the English key.');

// ASCII terminals: transliteration, a script without one stays English, values are not transliterated, display() never shows controls.
$ascii = new ConsoleText($german, true);
translated($ascii->t('Appliance overview') === 'Geraeteuebersicht' && $ascii->t('Müll {x}', ['x' => 1]) === 'Strasse 1' && $ascii->t('Weight') === 'Groesse', 'ASCII: ae oe ue ss.');
translated($ascii->t('Cyrillic') === 'Cyrillic', 'ASCII: a text with a letter that has no transliteration stays English.');
translated(ConsoleText::transliterate('æøå ÆØÅ ÄÖÜß éèê àçî ñ ł') === 'aeoeaa AEOEAa AeOeUess eee aci n l' && ConsoleText::transliterate('Привет') === null, 'Transliteration table: Danish, German, French, Italian, Polish; Cyrillic has none.');
translated($ascii->display($ascii->t('Appliance on {device}', ['device' => 'Jürgen'])) === 'Geraet auf J?rgen' || $ascii->display('Gerät') === 'Ger?t', 'ASCII display never shows non-ASCII.');
$utf = new ConsoleText($german);
translated($utf->display("Grö\u{00DF}e \u{2713} \e[31m\u{009B}31m \u{202E}x\n2") === "Größe ✓ ?[31m?31m ?x\n2", 'UTF-8 display keeps letters and symbols, replaces controls, C1 and bidi marks: ' . json_encode($utf->display("Grö\u{00DF}e \u{2713} \e[31m\u{009B}31m \u{202E}x\n2"), JSON_UNESCAPED_UNICODE));
translated($english->display('Größe') === 'Gr??e' && $english->display("a\tb\e") === 'a?b?', 'English display stays ASCII: today\'s behavior.');
translated($utf->display("bad\xff") === 'bad?', 'Invalid UTF-8 is replaced.');

// A console screen rendered with the German catalogue shows German, English stays English.
$snapshot = ['hostname' => 'fw.example.test', 'firmware' => 'UEFI', 'uptime' => '0d 1h 2m', 'configuration' => 'Loaded', 'administrator' => 'set',
	'gateways' => [], 'firewall' => null, 'fleet' => null, 'interfaces' => [['role' => 'WAN', 'device' => 'em0', 'link' => 'active', 'addresses' => ['192.0.2.1/24'], 'mtu' => 1500, 'mac' => 'aa']]];
$available = array_fill(0, 19, true);
$screens = [];
foreach (['en' => $english, 'de' => $de] as $name => $text) {
	$frames = [];
	$menu = new FullScreenConsole(new TranslationKeys(['enter']), static function (string $out) use (&$frames): void { $frames[] = $out; }, 100, 30, new Theme(true, true), $text);
	translated($menu->menu($snapshot, $available, static fn(): array => [], '') === '1', 'The menu still returns the action number.');
	$screens[$name] = implode("\n", translatedRows($frames));
}
translated(str_contains($screens['en'], 'Actions') && str_contains($screens['en'], 'Appliance overview') && str_contains($screens['en'], 'No default route') && str_contains($screens['en'], 'Up/Down move'), 'The English screen is English.');
translated(str_contains($screens['de'], 'Aktionen') && str_contains($screens['de'], 'Geräteübersicht') && str_contains($screens['de'], 'Keine Standardroute')
	&& str_contains($screens['de'], 'Auf/Ab bewegen') && str_contains($screens['de'], 'Schnittstellen') && str_contains($screens['de'], 'Neustart')
	&& !str_contains($screens['de'], 'Actions'), 'The German screen is German (menu entries come from the catalogue too).');
translated(!str_contains($screens['de'], 'Network details'), 'No English is left where the catalogue has the text.');
// The frame stays aligned: every painted row is at most as wide as the screen.
foreach (explode("\n", $screens['de']) as $row) {
	translated(TextWidth::width($row) <= 100, 'A German row fits the screen: ' . $row);
}
// A prompt, a result with umlauts and a status line.
$frames = [];
$shown = new FullScreenConsole(new TranslationKeys(['enter']), static function (string $out) use (&$frames): void { $frames[] = $out; }, 100, 30, new Theme(true, true), $de);
$shown->show("Größenänderung wurde abgebrochen, bitte später erneut versuchen. Überprüfen Sie die Schnittstellenzuweisung genau.", '');
$rows = translatedRows($frames);
translated(str_contains(implode("\n", $rows), 'Ergebnis') && str_contains(implode("\n", $rows), 'Größenänderung'), 'The result screen shows the translated title and the umlauts.');
$frames = [];
$typed = new FullScreenConsole(new TranslationKeys(['ä', 'ö', 'ü', 'ß', 'æ', 'ø', 'å', 'backspace', 'enter']), static function (string $out) use (&$frames): void { $frames[] = $out; }, 100, 30, new Theme(true, true), $de);
translated($typed->input('Name?') === 'äöüßæø', 'Typed letters and backspace work on characters, not bytes.');
translated(str_contains(implode("\n", translatedRows($frames)), 'Wert eingeben'), 'The question screen is translated.');

// Typed words and commands are never translated: ConsoleActions prompts in German keep every word the operator must enter.
$actions = new ConsoleActions(command: static fn(array $argv) => new FreeSense\System\CommandOutput(0, ''), executable: static fn(string $path): bool => true, text: $de);
$prompt = $actions->prompt(5);
translated($prompt !== null && str_contains($prompt, 'REBOOT') && str_contains($prompt, 'REROOT') && str_contains($prompt, 'SINGLE USER') && str_contains($prompt, 'Geben Sie'), 'The restart prompt is German and keeps its words: ' . $prompt);
translated($actions->prompt(6) === 'Geben Sie POWER OFF ein, um das Gerät anzuhalten.', 'The power-off prompt keeps POWER OFF.');
translated($actions->run(6, 'power off') === 'Power action cancelled.', 'A word typed in another case still cancels (and a message without entry stays English).');
$plain = new ConsoleActions(command: static fn(array $argv) => new FreeSense\System\CommandOutput(0, ''), executable: static fn(string $path): bool => true);
translated($plain->prompt(6) === 'Type POWER OFF to halt the appliance.', 'The English prompt is unchanged.');

// ApplianceConsole: the command line answers in the console language; the confirmation flag tells a caller it asked a question.
$dir = rtrim(sys_get_temp_dir(), '/') . '/fs-console-translation-' . bin2hex(random_bytes(5));
mkdir($dir, 0700);
try {
	$store = new FreeSense\Config\ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><system><hostname>fw</hostname></system><interfaces/></freesense>');
	$collector = IfconfigFixture::collector(static fn(array $args): string => "em0: flags=1<UP> mtu 1500\n");
	$closed = 0;
	$console = new ApplianceConsole($store, $collector, 'UEFI', static function () use (&$closed): void { $closed++; }, null, null, $de);
	translated(!$console->awaitsConfirmation(), 'No question is open yet.');
	translated($console->handle('poweroff') === 'Geben Sie POWER OFF ein, um dieses Gerät herunterzufahren. Jede andere Eingabe bricht ab.', 'The shutdown question is German and keeps POWER OFF.');
	translated($console->awaitsConfirmation() && $console->handle('no') === 'Das Herunterfahren wurde abgebrochen.' && !$console->awaitsConfirmation() && $closed === 0, 'Anything else cancels and is answered in German.');
} finally {
	foreach (['config.xml', 'config.lock'] as $file) {
		if (is_file("$dir/$file")) unlink("$dir/$file");
	}
	foreach (glob("$dir/*") ?: [] as $left) {
		is_dir($left) ? @rmdir($left) : @unlink($left);
	}
	@rmdir($dir);
}

// The dashboard of the plain console aligns German columns by display width and clips by columns.
$board = new ConsoleDashboard($de);
$home = $board->home($snapshot, 80, 24);
foreach (explode("\n", $home) as $line) {
	$visible = (string)preg_replace('/\e\[[0-9;]*[A-Za-z]/', '', $line);
	translated(TextWidth::width($visible) <= 79, 'A dashboard line fits 80 columns: ' . $visible);
}
translated(str_contains($home, 'Aktionen') && str_contains($home, 'Keine Standardroute'), 'The plain dashboard is German.');
translated(str_contains((new ConsoleDashboard())->home($snapshot, 80, 24), 'No default route'), 'The plain dashboard is English by default.');

// The real catalogues: German and Danish render the whole menu and keep every typed word of the console prompts.
$catalogues = new Catalogues();
foreach (['de_DE', 'da_DK'] as $code) {
	$translator = FreeSense\Language\Translator::fromCatalogue($catalogues->load($code) ?? throw new RuntimeException("$code is not installed."));
	$text = new ConsoleText($translator);
	$labels = array_map($text->t(...), ConsoleDashboard::OPTIONS);
	translated(count(array_filter($labels, static fn(string $label, int $i): bool => $label !== ConsoleDashboard::OPTIONS[$i], ARRAY_FILTER_USE_BOTH)) >= 15, "$code translates the menu names.");
	$actions = new ConsoleActions(command: static fn(array $argv) => new FreeSense\System\CommandOutput(0, ''), executable: static fn(string $path): bool => true,
		store: null, text: $text);
	foreach ([2 => ['wan DEVICE DHCP', 'GATEWAY'], 5 => ['REBOOT', 'REROOT', 'SINGLE USER'], 6 => ['POWER OFF'], 9 => ['INFO'], 11 => ['RESTART GUI'], 16 => ['RESTART PHP-FPM']] as $number => $words) {
		$prompt = $actions->prompt($number);
		translated($prompt !== null && $prompt !== (new ConsoleActions(executable: static fn(string $path): bool => true))->prompt($number), "$code translates prompt $number.");
		foreach ($words as $word) {
			translated(str_contains((string)$prompt, $word), "$code keeps $word in prompt $number: $prompt");
		}
	}
}

echo "Console translation: German screen, typed words, plurals, ASCII, real catalogues.\n";
