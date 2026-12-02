<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiIdentity;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\{FormError,ManagementResponse,ManagementRouter,RequestLanguage,ResponseTranslation};
use FreeSense\Language\{Catalogue,Catalogues,ResponseText,Translations,Translator};
use FreeSense\Web\AccountAppearance;

/*
 * Server-authored messages are translated on the server, where the response is built (phase 2 of planning/language-system.md):
 * the sentence matching of Translator::message() (what the browser used to do with serverMessage), the body walker, and
 * the router answering German and English requests.
 */
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function serverCheck(bool $ok, string $message): void { if (!$ok) throw new RuntimeException($message); }

/** Makes php://input readable in the CLI. */
final class ServerBody {
	public static string $text = '';
	private int $position = 0;
	public $context;
	public function stream_open(string $path, string $mode, int $options, ?string &$opened): bool { return $path === 'php://input'; }
	public function stream_read(int $count): string { $chunk = substr(self::$text, $this->position, $count); $this->position += strlen($chunk); return $chunk; }
	public function stream_eof(): bool { return $this->position >= strlen(self::$text); }
	public function stream_stat(): array { return []; }
}
stream_wrapper_unregister('php');
stream_wrapper_register('php', ServerBody::class);

$stage = dirname(__DIR__) . '/src/usr/local';

// ---- 1. Sentence matching, ported from the browser tests (tests/web/test_configuration_import.py, test_network_devices.py) ----
$german = Translator::fromCatalogue(Catalogue::fromFile("$stage/share/FreeSense/lang/core/de_DE.json"));
$lines = json_decode((string)file_get_contents(__DIR__ . '/fixtures/import-german-lines.json'), true, flags: JSON_THROW_ON_ERROR);
serverCheck(count($lines) >= 9, 'The import sample lines are missing.');
foreach ($lines as [$english, $expected]) {
	serverCheck($german->message($english) === $expected, "The import line was not translated like the browser did: $english\n got: " . $german->message($english));
}
foreach ([
	'The device em1.10 is used by interface OPT1. Remove those first.' => 'Das Gerät em1.10 wird verwendet von: interface OPT1. Entfernen Sie diese zuerst.',
	'Waiting for em2, vlan0.5.' => 'Wartet auf em2, vlan0.5.',
	'A sentence nobody translated.' => 'A sentence nobody translated.',
	'Select a listed value.' => 'Wählen Sie einen Wert aus der Liste.',
] as $english => $expected) {
	serverCheck($german->message($english) === $expected, "Device message differs: $english");
}
serverCheck($german->message('') === '' && $german->message('em0') === 'em0', 'An empty text or a name is its own translation.');

// The placeholder rules on a small catalogue: longest fixed text first, a device or number is one word, parts are translated.
$small = new Translator([
	'Cannot {what}.' => 'Kann {what} nicht.',
	'Cannot delete {name} now.' => '{name} kann jetzt nicht gelöscht werden.',
	'{device} {number} errors' => '{device}: {number} Fehler',
	'Port {a} to {b} is busy.' => 'Port {a} bis {b} ist belegt.',
	'The disk is full' => 'Die Platte ist voll',
	'The disk is full.' => 'Die Platte ist voll.',
	'Cannot start: {reason}.' => 'Start nicht möglich: {reason}.',
	'The link is down' => 'Die Verbindung ist unterbrochen',
	'{count} files left' => ['one' => 'noch eine Datei', 'other' => 'noch {count} Dateien'],
	'a {x} b' => 'kurz {x}',
	'Check {name}; it {state}' => 'Prüfe {name}; er {state}',
], 'one_other');
serverCheck($small->message('Cannot delete web now.') === 'web kann jetzt nicht gelöscht werden.', 'The longest fixed text must win.');
serverCheck($small->message('Cannot sleep.') === 'Kann sleep nicht.', 'A shorter pattern still matches its own texts.');
serverCheck($small->message('em0 5 errors') === 'em0: 5 Fehler', 'A device and a number are single words.');
serverCheck($small->message('em0 lan 5 errors') === 'em0 lan 5 errors', 'A device must not span words.');
serverCheck($small->message('Port 80 to 90 is busy.') === 'Port 80 bis 90 ist belegt.', 'Two placeholders.');
serverCheck($small->message('Cannot start: The disk is full.') === 'Start nicht möglich: Die Platte ist voll.', 'A part that is a sentence with its period is translated.');
serverCheck($small->message('Cannot start: The link is down.') === 'Start nicht möglich: Die Verbindung ist unterbrochen.', 'A part that is a sentence without its final period is translated.');
serverCheck($small->message('Cannot start: Something else.') === 'Start nicht möglich: Something else.', 'An unknown part stays.');
serverCheck($small->message('1 files left') === 'noch eine Datei' && $small->message('3 files left') === 'noch 3 Dateien' && $small->message('x files left') === 'noch x Dateien', 'A plural entry follows the number in the text.');
serverCheck($small->message("Cannot a\nb.") === "Cannot a\nb.", 'A placeholder does not span lines.');
serverCheck($small->message('a x b') === 'a x b', 'A key without enough fixed text is not a pattern.');
serverCheck($small->message('Check web; it works') === 'Prüfe web; er works', 'A short fixed text with the "}; it {" form is a pattern.');
serverCheck($small->message('Cannot (a+b)?.') === 'Kann (a+b)? nicht.', 'Pattern text is escaped.');
// text() counts like the browser's message(): a numeric count picks the form, no count the "other" form.
serverCheck($small->text('{count} files left', ['count' => 1]) === 'noch eine Datei' && $small->text('{count} files left') === 'noch {count} Dateien', 'text() and plural forms.');

// ---- 2. The response body walker --------------------------------------------------------------------------------------
$walker = new ResponseText($german);
$body = $walker->body(['error' => ['code' => 'invalid_fields', 'message' => 'Check the highlighted appearance settings.',
	'fields' => ['mode' => 'Select a listed value.', 'other' => 'Unknown words here.']]]);
serverCheck($body['error']['code'] === 'invalid_fields' && $body['error']['message'] === 'Prüfen Sie die markierten Darstellungseinstellungen.'
	&& $body['error']['fields'] === ['mode' => 'Wählen Sie einen Wert aus der Liste.', 'other' => 'Unknown words here.'], 'The error envelope was not translated, or a code changed.');
$receipt = $walker->body(['data' => ['message' => 'Select a listed value.', 'warnings' => ['Select a listed value.'], 'revision' => 'Select a listed value.',
	'rows' => [['name' => 'Select a listed value.', 'last_error' => 'Select a listed value.', 'description' => 'Save', 'state' => 'failed', 'message' => 'Select a listed value.'],
		['time' => 1, 'message' => 'Select a listed value.']],
	'pending' => ['em0' => 'Select a listed value.'], 'unsupported' => ['Select a listed value.'], 'required' => ['Select a listed value.']]]);
$choice = 'Wählen Sie einen Wert aus der Liste.';
serverCheck($receipt['data']['message'] === $choice && $receipt['data']['warnings'] === [$choice] && $receipt['data']['pending'] === ['em0' => $choice]
	&& $receipt['data']['unsupported'] === [$choice] && $receipt['data']['required'] === [$choice], 'The receipt fields were not translated.');
serverCheck($receipt['data']['revision'] === 'Select a listed value.' && $receipt['data']['rows'][0]['name'] === 'Select a listed value.'
	&& $receipt['data']['rows'][0]['description'] === 'Save', 'Account data and unlisted fields must stay as they are.');
serverCheck($receipt['data']['rows'][0]['last_error'] === $choice && $receipt['data']['rows'][0]['message'] === $choice, 'A row error and a row message with a state were not translated.');
serverCheck($receipt['data']['rows'][1]['message'] === 'Select a listed value.', 'A log line (a message without a state) must stay.');
$facts = $walker->body(['data' => ['facts' => ['removes' => ['Select a listed value.'], 'other' => ['Select a listed value.']]]]);
$object = $walker->body(['error' => ['message' => 'Select a listed value.', 'fields' => (object)['mode' => 'Select a listed value.']]]);
serverCheck($object['error']['fields'] instanceof stdClass && $object['error']['fields']->mode === $choice && $object['error']['message'] === $choice, 'Fields sent as an object were not translated.');
serverCheck($facts['data']['facts'] === ['removes' => [$choice], 'other' => ['Select a listed value.']], 'Only the removes of the facts are sentences.');
serverCheck($walker->body(['data' => 'text', 'x' => 1]) === ['data' => 'text', 'x' => 1], 'Other bodies stay.');

// ---- 3. The router answers in the language of the request ------------------------------------------------------------------
$root = realpath(sys_get_temp_dir()) . '/fs-server-message-' . bin2hex(random_bytes(6));
$prefix = "$root/usr";
$lang = "$prefix/share/FreeSense/lang/core";
$config = "$root/config";
mkdir($lang, 0700, true);
mkdir($config, 0700);
$meta = static fn(string $code, string $tag, string $native): array => ['code' => $code, 'tag' => $tag, 'name' => $native, 'native' => $native, 'plural' => 'one_other', 'version' => 1];
$write = static fn(string $code, array $entries) => file_put_contents("$lang/$code.json", json_encode(['_meta' => $meta($code, str_replace('_', '-', $code), $code)] + $entries, JSON_THROW_ON_ERROR));
$entries = ['A valid API key is required.' => 'Ein gültiger API-Schlüssel ist erforderlich.', 'Select a listed value.' => 'Wählen Sie einen Wert aus der Liste.',
	'Your account settings changed. Refresh before saving.' => 'Ihre Kontoeinstellungen wurden geändert. Aktualisieren Sie die Seite vor dem Speichern.',
	'Check the highlighted fields.' => 'Prüfen Sie die markierten Felder.',
	'Alias "{name}" is not imported: 2.0 holds at most {number} aliases.' => 'Alias „{name}“ wird nicht importiert: 2.0 fasst höchstens {number} Aliase.'];
$write('de_DE', $entries);
$write('fr_FR', ['A valid API key is required.' => 'Une clé API valide est requise.']);
try {
	$store = new ConfigurationStore($config);
	$secret = str_repeat('A', 43);
	$configure = static function (string $system) use ($store, $secret): void {
		$store->save('<freesense format="2.0"><system><user><name>first</name><uid>64</uid><priv>page-all</priv><priv>page-system-restapi-keys</priv></user>' . $system
			. '</system><restapi><enable/><apitoken><id>000000000001</id><username>first</username><hash>' . hash('sha256', $secret)
			. '</hash></apitoken></restapi></freesense>');
	};
	$header = 'Bearer fsk_000000000001_' . $secret;
	$router = new ManagementRouter($prefix, $config, '', '', 0);
	$call = static function (string $method, string $uri, string $authorization = '', string $body = '', array $extra = []) use ($router): array {
		ServerBody::$text = $body;
		$server = $extra + ['HTTP_HOST' => '127.0.0.1:8089', 'SERVER_PORT' => '8089', 'REMOTE_ADDR' => '127.0.0.1', 'REQUEST_METHOD' => $method,
			'REQUEST_URI' => $uri, 'HTTP_AUTHORIZATION' => $authorization, 'CONTENT_LENGTH' => (string)strlen($body), 'CONTENT_TYPE' => 'application/json',
			'HTTP_ORIGIN' => 'http://127.0.0.1:8089', 'HTTP_X_FREESENSE_COMMAND' => 'saveAccountAppearance'];
		$packet = $router->dispatch($server)->packet();
		return [$packet['status'], $packet['body']];
	};
	$revision = static function () use ($call, $header): string {
		$read = $call('GET', '/api/v1/me/preferences', $header);
		return $read[1]['data']['revision'] ?? throw new RuntimeException('No preferences: ' . json_encode($read));
	};

	// English system language: everything stays as it is (fast path).
	$configure('');
	[$status, $answer] = $call('GET', '/api/v1/session', 'Bearer fsk_000000000009_' . $secret);
	serverCheck($status === 401 && $answer['error']['code'] === 'unauthorized' && $answer['error']['message'] === 'A valid API key is required.', 'English request changed.');
	[$status, $answer] = $call('PUT', '/api/v1/me/preferences', $header, json_encode(['revision' => $revision(), 'mode' => 'bogus']));
	serverCheck($status === 422 && $answer['error']['fields']->mode === 'Select a listed value.' && $answer['error']['message'] === 'Check the highlighted fields.', 'English field error changed: ' . json_encode($answer));

	// German system language: a plain message, a field error and a conflict error; codes and field names stay English.
	$configure('<language>de_DE</language>');
	[$status, $answer] = $call('GET', '/api/v1/session', 'Bearer fsk_000000000009_' . $secret);
	serverCheck($status === 401 && $answer['error']['code'] === 'unauthorized' && $answer['error']['message'] === 'Ein gültiger API-Schlüssel ist erforderlich.', 'A plain message was not translated.');
	[$status, $answer] = $call('PUT', '/api/v1/me/preferences', $header, json_encode(['revision' => $revision(), 'mode' => 'bogus']));
	serverCheck($status === 422 && $answer['error']['code'] === 'invalid_fields' && array_keys((array)$answer['error']['fields']) === ['mode']
		&& $answer['error']['fields']->mode === 'Wählen Sie einen Wert aus der Liste.'
		&& $answer['error']['message'] === 'Prüfen Sie die markierten Felder.', 'A field error was not translated: ' . json_encode($answer));
	[$status, $answer] = $call('PUT', '/api/v1/me/preferences', $header, json_encode(['revision' => str_repeat('0', 64), 'mode' => 'light']));
	serverCheck($status === 409 && $answer['error']['code'] === 'revision_conflict'
		&& $answer['error']['message'] === 'Ihre Kontoeinstellungen wurden geändert. Aktualisieren Sie die Seite vor dem Speichern.', 'A conflict error was not translated: ' . json_encode($answer));
	// A successful read keeps its data: appearance values are never text to translate.
	$read = $call('GET', '/api/v1/me/preferences', $header);
	serverCheck($read[0] === 200 && $read[1]['data']['mode'] === 'dark', 'A read changed.');

	// A placeholder sentence goes through the same boundary (the response of any command).
	$translation = new ResponseTranslation(new Translations(new Catalogues("$prefix/share/FreeSense/lang")), $config);
	$request = new RequestLanguage();
	$request->note($store->document());
	$sentence = ManagementResponse::error(422, 'import_blocked', 'Alias "web" is not imported: 2.0 holds at most 5000 aliases.');
	$packet = $translation->apply($sentence, $request)->packet();
	serverCheck($packet['body']['error']['message'] === 'Alias „web“ wird nicht importiert: 2.0 fasst höchstens 5000 Aliase.' && $packet['body']['error']['code'] === 'import_blocked',
		'A placeholder sentence was not translated.');
	$conflict = (new FormError(409, 'activation_conflict', 'Alias "web" is not imported: 2.0 holds at most 7 aliases.'))->response();
	serverCheck($translation->apply($conflict, $request)->packet()['body']['error']['message'] === 'Alias „web“ wird nicht importiert: 2.0 fasst höchstens 7 Aliase.', 'A FormError was not translated.');

	// The account language wins over the system language, English included.
	$document = $store->document();
	$identity = ApiIdentity::authenticate($document, $header, time()) ?? throw new RuntimeException('Fixture owner unavailable.');
	$catalogues = new Catalogues("$prefix/share/FreeSense/lang");
	$appearance = new AccountAppearance($config, $identity, $catalogues);
	$appearance->change($appearance->read()['revision'], ['language' => 'en_US']);
	[$status, $answer] = $call('PUT', '/api/v1/me/preferences', $header, json_encode(['revision' => $revision(), 'mode' => 'bogus']));
	serverCheck($answer['error']['fields']->mode === 'Select a listed value.', 'The account language English must beat the German system language.');
	$appearance->change($appearance->read()['revision'], ['language' => 'fr_FR']);
	[, $answer] = $call('PUT', '/api/v1/me/preferences', $header, json_encode(['revision' => $revision(), 'mode' => 'bogus']));
	serverCheck($answer['error']['fields']->mode === 'Select a listed value.', 'A language without that text leaves English.');

	// A catalogue edited on disk is picked up by the same router; a removed language falls back to English.
	$appearance->change($appearance->read()['revision'], ['language' => 'de_DE']);
	$write('de_DE', $entries + ['Brand new text.' => 'Brandneuer Text.']);
	clearstatcache();
	touch("$lang/de_DE.json", time() + 5);
	$translation = new ResponseTranslation(new Translations($catalogues), $config);
	$new = ManagementResponse::error(422, 'x', 'Brand new text.');
	serverCheck($translation->apply($new, $request)->packet()['body']['error']['message'] === 'Brandneuer Text.', 'A new text was not found.');
	$write('de_DE', $entries + ['Brand new text.' => 'Anderer Text.']);
	touch("$lang/de_DE.json", time() + 10);
	serverCheck($translation->apply($new, $request)->packet()['body']['error']['message'] === 'Anderer Text.', 'A changed file was not reloaded.');
	unlink("$lang/de_DE.json");
	[$status, $answer] = $call('PUT', '/api/v1/me/preferences', $header, json_encode(['revision' => $revision(), 'mode' => 'bogus']));
	serverCheck($status === 422 && $answer['error']['fields']->mode === 'Select a listed value.', 'A removed language must fall back to English without breaking the page.');
} finally {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $item) {
		$item->isDir() ? @rmdir($item->getPathname()) : @unlink($item->getPathname());
	}
	@rmdir($root);
}
echo "Server message translation passed.\n";
