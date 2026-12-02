<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\ManagementRouter;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Language\{Catalogue,Catalogues,ResponseText,Translator};

/*
 * Optional Packages ship their own language files (phase 4 of planning/language-system.md): `lang/<package-id>/<code>.json`
 * next to `lang/core/`. A package installed in a temporary prefix adds its German text to a package page, its menu and
 * its errors; removing it removes that text; a malformed, oversized or mislabelled package file is refused alone and
 * neither the package nor the core language is affected.
 */
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/fixtures/LangDemoPage.php';

function packageLangCheck(bool $ok, string $message): void { if (!$ok) throw new RuntimeException($message); }

/** Makes php://input readable in the CLI. */
final class PackageLangBody {
	public static string $text = '';
	private int $position = 0;
	public $context;
	public function stream_open(string $path, string $mode, int $options, ?string &$opened): bool { return $path === 'php://input'; }
	public function stream_read(int $count): string { $chunk = substr(self::$text, $this->position, $count); $this->position += strlen($chunk); return $chunk; }
	public function stream_eof(): bool { return $this->position >= strlen(self::$text); }
	public function stream_stat(): array { return []; }
}
stream_wrapper_unregister('php');
stream_wrapper_register('php', PackageLangBody::class);

/** The first array in a nested response that has this id. */
function packageLangFind(mixed $node, string $id): ?array {
	if (!is_array($node)) return null;
	if (($node['id'] ?? null) === $id) return $node;
	foreach ($node as $child) {
		if (($found = packageLangFind($child, $id)) !== null) return $found;
	}
	return null;
}

$root = realpath(sys_get_temp_dir()) . '/fs-package-lang-' . bin2hex(random_bytes(6));
$prefix = "$root/usr";
$lang = "$prefix/share/FreeSense/lang";
$manifests = "$prefix/share/FreeSense/web-packages";
$config = "$root/config";
foreach ([$lang . '/core', $lang . '/langdemo', $manifests, $config] as $directory) mkdir($directory, 0700, true);
$meta = static fn(string $code): array => ['code' => $code, 'tag' => str_replace('_', '-', $code), 'name' => $code, 'native' => "Native $code", 'plural' => 'one_other', 'version' => 1];
$write = static fn(string $owner, string $code, array $entries) => file_put_contents("$lang/$owner/$code.json", json_encode(['_meta' => $meta($code)] + $entries, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE));
$core = ['A valid API key is required.' => 'Ein gültiger API-Schlüssel ist erforderlich.', 'Services' => 'Dienste'];
$package = ['Demo page' => 'Demo-Seite', 'Demo menu' => 'Demo-Menü', 'Demo tab' => 'Demo-Reiter', 'Langdemo' => 'Demo-Gruppe', 'Save demo' => 'Demo speichern',
	'Save the demo?' => 'Die Demo speichern?', 'Demo name' => 'Demo-Name', 'Demo widget' => 'Demo-Widget', 'Shows the demo.' => 'Zeigt die Demo.',
	'The demo refused this.' => 'Die Demo hat das abgelehnt.', 'Demo name is bad.' => 'Der Demo-Name ist ungültig.', 'Demo saved.' => 'Demo gespeichert.',
	'Demo waits for a restart.' => 'Die Demo wartet auf einen Neustart.', 'Demo service' => 'Demo-Dienst', 'Runs the demo.' => 'Führt die Demo aus.'];
$write('core', 'de_DE', $core);
$write('langdemo', 'de_DE', $package);
file_put_contents("$manifests/langdemo.json", json_encode(['id' => 'langdemo', 'title' => 'Demo page', 'menu' => 'Services', 'menuTitle' => 'Demo menu',
	'pagePath' => '/services/langdemo', 'module' => 'langdemo', 'tab' => ['group' => 'langdemo', 'label' => 'Demo tab', 'order' => 1],
	'area' => 'packages.langdemo', 'pageGrant' => 'page-system-restapi-keys', 'provider' => 'FreeSense\\Packages\\LangDemo\\Page',
	'serviceLabel' => 'Runs the demo.',
	'dashboardWidget' => ['title' => 'Demo widget', 'description' => 'Shows the demo.', 'category' => 'Services', 'size' => 'md', 'sizes' => ['sm', 'md'], 'every' => 30],
	'operations' => ['save' => ['path' => 'settings', 'label' => 'Save demo', 'encoding' => 'json', 'confirmation' => 'Save the demo?',
		'fields' => ['name' => ['type' => 'string', 'required' => true, 'maxBytes' => 20, 'label' => 'Demo name', 'format' => 'printableLine']]]]],
	JSON_THROW_ON_ERROR));
try {
	$store = new ConfigurationStore($config);
	$secret = str_repeat('B', 43);
	$store->save('<freesense format="2.0"><system><language>de_DE</language><user><name>first</name><uid>64</uid><priv>page-all</priv><priv>page-system-restapi-keys</priv></user></system><restapi><enable/>'
		. '<apitoken><id>000000000001</id><username>first</username><hash>' . hash('sha256', $secret) . '</hash></apitoken></restapi></freesense>');
	$header = 'Bearer fsk_000000000001_' . $secret;
	$router = new ManagementRouter($prefix, $config, '', '', 0);
	$call = static function (string $method, string $uri, string $body = '', string $command = '') use ($router, $header): array {
		PackageLangBody::$text = $body;
		$packet = $router->dispatch(['HTTP_HOST' => '127.0.0.1:8089', 'SERVER_PORT' => '8089', 'REMOTE_ADDR' => '127.0.0.1', 'REQUEST_METHOD' => $method,
			'REQUEST_URI' => $uri, 'HTTP_AUTHORIZATION' => $header, 'CONTENT_LENGTH' => (string)strlen($body), 'CONTENT_TYPE' => 'application/json',
			'HTTP_ORIGIN' => 'http://127.0.0.1:8089', 'HTTP_X_FREESENSE_COMMAND' => $command])->packet();
		return [$packet['status'], $packet['body']];
	};
	$save = static fn(string $name): array => $call('PUT', '/api/v1/packages/langdemo/settings', json_encode(['name' => $name]), 'package.langdemo.save');

	// The package is registered and valid; its file is found and merged below core.
	packageLangCheck(array_keys(PackageRegistration::installed($prefix)) === ['langdemo'] && PackageRegistration::languageProblems($prefix) === [], 'The demo package or its language file is invalid.');
	$merged = (new Catalogues($lang))->load('de_DE');
	packageLangCheck($merged !== null && $merged->entries['Demo page'] === 'Demo-Seite' && $merged->entries['Services'] === 'Dienste', 'The package text did not reach the merged catalogue.');

	// 1. The session: page title, menu title, tab, navigation entry and tab group.
	[$status, $answer] = $call('GET', '/api/v1/session');
	packageLangCheck($status === 200, 'No session: ' . json_encode($answer));
	$page = $answer['data']['packagePages'][0];
	packageLangCheck($page['title'] === 'Demo-Seite' && $page['menuTitle'] === 'Demo-Menü' && $page['tab']['label'] === 'Demo-Reiter' && $page['id'] === 'langdemo' && $page['path'] === '/services/langdemo',
		'The package page entry was not translated or lost a field: ' . json_encode($page));
	packageLangCheck((packageLangFind($answer['data']['navigation']['menu'], 'package-page-langdemo')['label'] ?? '') === 'Demo-Menü', 'The menu entry was not translated.');
	packageLangCheck((packageLangFind($answer['data']['navigation']['tabs'], 'package-langdemo')['label'] ?? '') === 'Demo-Gruppe'
		&& (packageLangFind($answer['data']['navigation']['tabs'], 'package-langdemo')['items'][0]['label'] ?? '') === 'Demo-Reiter', 'The tab group was not translated.');

	// 2. The commands: label, confirmation and field labels of the package; a core command is left to the browser.
	[, $answer] = $call('GET', '/api/v1/forms');
	$command = $answer['data']['operations']->{'package.langdemo.save'} ?? $answer['data']['operations']['package.langdemo.save'] ?? null;
	$command = json_decode(json_encode($command), true);
	packageLangCheck($command['label'] === 'Demo speichern' && $command['confirmation'] === 'Die Demo speichern?' && $command['fields']['name']['label'] === 'Demo-Name'
		&& $command['fields']['name']['maxBytes'] === 20 && $command['path'] === '/api/v1/packages/langdemo/settings', 'The package command was not translated: ' . json_encode($command));

	// 3. The package page: title, a status summary beside its state; other values (account data) stay.
	[, $answer] = $call('GET', '/api/v1/packages/langdemo');
	packageLangCheck($answer['data']['title'] === 'Demo-Seite' && $answer['data']['values']['status']['summary'] === 'Die Demo wartet auf einen Neustart.'
		&& $answer['data']['values']['status']['state'] === 'pending' && $answer['data']['values']['note'] === 'Demo waits for a restart.',
		'The package page was not translated as expected: ' . json_encode($answer));

	// 4. The package's errors and receipt go through the response boundary.
	[$status, $answer] = $save('refuse');
	packageLangCheck($status === 409 && $answer['error']['code'] === 'package_refused' && $answer['error']['message'] === 'Die Demo hat das abgelehnt.', 'A refusal was not translated: ' . json_encode($answer));
	[$status, $answer] = $save('bad');
	packageLangCheck($status === 422 && ((array)$answer['error']['fields'])['name'] === 'Der Demo-Name ist ungültig.', 'A field error was not translated: ' . json_encode($answer));
	[$status, $answer] = $save('ok');
	packageLangCheck($status === 200 && $answer['data']['message'] === 'Demo gespeichert.' && $answer['data']['name'] === 'ok', 'A receipt was not translated: ' . json_encode($answer));

	// 5. The dashboard widget and the service row.
	[$status, $answer] = $call('GET', '/api/v1/dashboard/layout');
	packageLangCheck($status === 200 && $answer['data']['catalogue']['pkg-langdemo']['title'] === 'Demo-Widget'
		&& $answer['data']['catalogue']['pkg-langdemo']['description'] === 'Zeigt die Demo.', 'The widget was not translated: ' . json_encode($answer['data']['catalogue']['pkg-langdemo'] ?? $answer));
	$rows = (new ResponseText(Translator::fromCatalogue($merged)))->body(['data' => ['services' => [['id' => 'package-langdemo', 'name' => 'Demo menu', 'description' => 'Runs the demo.', 'state' => 'running'],
		['id' => 'dhcp4', 'name' => 'Demo menu', 'description' => 'Runs the demo.', 'state' => 'running']]]]);
	packageLangCheck($rows['data']['services'][0]['name'] === 'Demo-Menü' && $rows['data']['services'][0]['description'] === 'Führt die Demo aus.'
		&& $rows['data']['services'][1]['name'] === 'Demo menu', 'A package service row was not translated, or a core row was.');
	$labels = (new ResponseText(Translator::fromCatalogue($merged)))->body(['data' => ['navigation' => ['menu' => [['id' => 'package-page-x', 'label' => 'Demo menu (Services)', 'items' => []]]]]]);
	packageLangCheck($labels['data']['navigation']['menu'][0]['label'] === 'Demo-Menü (Dienste)', 'A menu label made unique with its section was not translated.');

	// 6. Language ownership: the same English text in two files keeps the core wording.
	$write('langdemo', 'de_DE', $package + ['Services' => 'Anderes Wort']);
	touch("$lang/langdemo/de_DE.json", time() + 5);
	packageLangCheck((new Catalogues($lang))->load('de_DE')->entries['Services'] === 'Dienste', 'A package replaced a core text.');
	$write('langdemo', 'de_DE', $package);
	touch("$lang/langdemo/de_DE.json", time() + 6);

	// 7. A malformed, oversized, mislabelled or stray package file is refused alone; core and the package stay.
	$bad = ['malformed' => '{"_meta":', 'oversized' => '{"_meta": {}, "x": "' . str_repeat('y', Catalogue::MAX_BYTES) . '"}',
		'placeholders' => json_encode(['_meta' => $meta('de_DE'), 'Hello {name}' => 'Hallo'])];
	foreach ($bad as $name => $content) {
		file_put_contents("$lang/langdemo/de_DE.json", $content);
		touch("$lang/langdemo/de_DE.json", time() + 20 + strlen($name));
		clearstatcache();
		$problems = PackageRegistration::languageProblems($prefix);
		packageLangCheck(array_keys($problems) === ["$lang/langdemo/de_DE.json"], "The $name package file was not reported: " . json_encode($problems));
		packageLangCheck(array_keys(PackageRegistration::installed($prefix)) === ['langdemo'], "The $name file disabled the package.");
		[, $answer] = $call('GET', '/api/v1/session');
		packageLangCheck($answer['data']['packagePages'][0]['title'] === 'Demo page', "The $name file left package text behind.");
		[$status, $answer] = $call('GET', '/api/v1/session');
		packageLangCheck(($merged = (new Catalogues($lang))->load('de_DE')) !== null && $merged->entries === $core, "The $name file broke the core language.");
		[$status, $answer] = $save('refuse');
		packageLangCheck($status === 409 && $answer['error']['message'] === 'The demo refused this.', "The $name file broke the English fallback.");
	}
	$write('langdemo', 'fr_FR', ['Demo page' => 'Page de démonstration']);
	file_put_contents("$lang/langdemo/de_DE.json", json_encode(['_meta' => $meta('fr_FR')]));
	file_put_contents("$lang/langdemo/notes.json", '{}');
	clearstatcache();
	$problems = PackageRegistration::languageProblems($prefix);
	packageLangCheck(array_keys($problems) === ["$lang/langdemo/de_DE.json", "$lang/langdemo/notes.json"], 'A mislabelled or stray file was not reported: ' . json_encode($problems));
	unlink("$lang/langdemo/notes.json");
	packageLangCheck(isset((new Catalogues($lang))->available()['fr_FR']), 'A package may bring a language that core lacks.');
	unlink("$lang/langdemo/fr_FR.json");

	// 8. Removing the package directory removes its German text; core German stays; the pages work in English.
	foreach (glob("$lang/langdemo/*") as $file) unlink($file);
	rmdir("$lang/langdemo");
	clearstatcache();
	[, $answer] = $call('GET', '/api/v1/session');
	packageLangCheck($answer['data']['packagePages'][0]['title'] === 'Demo page' && $answer['data']['packagePages'][0]['menuTitle'] === 'Demo menu', 'Package text stayed after the package language was removed.');
	[$status, $answer] = $save('bad');
	packageLangCheck($status === 422 && ((array)$answer['error']['fields'])['name'] === 'Demo name is bad.', 'The English field error is gone.');
	$unauthorised = $router->dispatch(['HTTP_HOST' => '127.0.0.1:8089', 'SERVER_PORT' => '8089', 'REMOTE_ADDR' => '127.0.0.1', 'REQUEST_METHOD' => 'GET',
		'REQUEST_URI' => '/api/v1/session', 'HTTP_AUTHORIZATION' => 'Bearer fsk_000000000009_' . $secret])->packet();
	packageLangCheck($unauthorised['body']['error']['message'] === 'Ein gültiger API-Schlüssel ist erforderlich.', 'The core German text is gone.');
	packageLangCheck(PackageRegistration::languageProblems($prefix) === [], 'A package without language files has no problems.');
} finally {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $item) {
		$item->isDir() ? @rmdir($item->getPathname()) : @unlink($item->getPathname());
	}
	@rmdir($root);
}
echo "Package language files passed.\n";
