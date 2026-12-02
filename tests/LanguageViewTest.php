<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiIdentity;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\{LanguageView,ManagementRoute};
use FreeSense\Language\Catalogues;
use FreeSense\Web\AccountAppearance;

/* GET /api/v1/language: the session language's bundle, empty for English, with an ETag; and its route registration. */
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function languageViewCheck(bool $ok, string $message): void { if (!$ok) throw new RuntimeException($message); }

languageViewCheck(ManagementRoute::resolve('/api/v1/language') === ManagementRoute::Language && ManagementRoute::Language->method() === 'GET'
	&& ManagementRoute::Language->permission() === null && ManagementRoute::Language->publicFile() === null, 'The route registration differs.');
languageViewCheck(ManagementRoute::Language->query('lang=de_DE') === ['lang' => 'de_DE'] && ManagementRoute::Language->query('') === [], 'The lang query was not accepted.');
foreach (['lang=de_DE&lang=en_US', 'other=1', 'lang[]=x', 'lang=../x'] as $bad) {
	try { ManagementRoute::Language->query($bad); throw new RuntimeException("Accepted query $bad."); } catch (InvalidArgumentException) {}
}

$root = realpath(sys_get_temp_dir()) . '/fs-language-view-' . bin2hex(random_bytes(6));
$lang = "$root/lang";
$config = "$root/config";
mkdir($lang . '/core', 0700, true);
mkdir($config, 0700);
file_put_contents("$lang/core/de_DE.json", json_encode(['_meta' => ['code' => 'de_DE', 'tag' => 'de-DE', 'name' => 'German', 'native' => 'Deutsch', 'plural' => 'one_other', 'version' => 1],
	'Save' => 'Speichern', '404' => 'Nicht gefunden', 'Hello {name}' => 'Hallo {name}'], JSON_THROW_ON_ERROR));
try {
	$store = new ConfigurationStore($config);
	$identityFor = static function (DOMDocument $document): ApiIdentity {
		return ApiIdentity::authenticate($document, 'Bearer fsk_000000000001_' . str_repeat('A', 43), time()) ?? throw new RuntimeException('Fixture owner unavailable.');
	};
	$configure = static function (string $system) use ($store): void {
		$store->save('<freesense format="2.0"><system><user><name>first</name><uid>64</uid><priv>page-all</priv></user>' . $system
			. '</system><restapi><enable/><apitoken><id>000000000001</id><username>first</username><hash>' . hash('sha256', str_repeat('A', 43))
			. '</hash><scopes>status:read</scopes></apitoken></restapi></freesense>');
	};
	$read = static function (array $query = [], array $server = []) use ($store, $config, $lang, $identityFor): array {
		$document = $store->document();
		$response = LanguageView::read(new Catalogues($lang), $config, $document, $identityFor($document), $query, $server);
		return $response->packet();
	};

	// English: an empty catalogue with the English meta, and a stable ETag.
	$configure('');
	$english = $read();
	languageViewCheck($english['status'] === 200 && $english['body']['data']['meta']['tag'] === 'en-US' && $english['body']['data']['meta']['code'] === 'en_US'
		&& $english['body']['data']['messages'] instanceof stdClass && get_object_vars($english['body']['data']['messages']) === [], 'English must give an empty bundle.');
	languageViewCheck(json_encode($english['body']['data']['messages']) === '{}', 'An empty bundle must encode as an object.');
	$etag = $english['headers']['ETag'];
	languageViewCheck(preg_match('/\A"[0-9a-f]{32}"\z/', $etag) === 1 && $english['headers']['Cache-Control'] === 'private, no-cache' && $read()['headers']['ETag'] === $etag, 'The ETag is not stable.');

	// The system language applies; numeric-looking keys stay an object.
	$configure('<language>de_DE</language>');
	$german = $read();
	$data = $german['body']['data'];
	languageViewCheck($data['meta']['code'] === 'de_DE' && $data['meta']['tag'] === 'de-DE' && $data['meta']['native'] === 'Deutsch'
		&& json_encode($data['messages']) === '{"Save":"Speichern","404":"Nicht gefunden","Hello {name}":"Hallo {name}"}', 'The system language bundle differs.');
	languageViewCheck($german['headers']['ETag'] !== $etag, 'The ETag must follow the content.');

	// 304 on a matching validator; a stale or foreign one gets the body.
	$tag = $german['headers']['ETag'];
	foreach ([$tag, 'W/' . $tag, '"x", ' . $tag, '*'] as $match) {
		$again = $read([], ['HTTP_IF_NONE_MATCH' => $match]);
		languageViewCheck($again['status'] === 304 && $again['body'] === '' && $again['headers']['ETag'] === $tag, "A matching If-None-Match ($match) must give 304.");
	}
	languageViewCheck($read([], ['HTTP_IF_NONE_MATCH' => '"other"'])['status'] === 200, 'A stale validator must give the body.');

	// An explicit lang wins; an unknown lang falls back to the session; English can be asked for.
	languageViewCheck($read(['lang' => 'en_US'])['body']['data']['meta']['code'] === 'en_US', 'English was not honoured over the German system language.');
	languageViewCheck($read(['lang' => 'xx_XX'])['body']['data']['meta']['code'] === 'de_DE', 'An unknown language did not fall back.');
	$configure('');
	languageViewCheck($read(['lang' => 'de_DE'])['body']['data']['meta']['code'] === 'de_DE' && $read(['lang' => 'xx_XX'])['body']['data']['meta']['code'] === 'en_US', 'The lang query differs.');

	// The account language beats the system language.
	$configure('<language>de_DE</language>');
	$document = $store->document();
	$appearance = new AccountAppearance($config, $identityFor($document));
	$appearance->change($appearance->read()['revision'], ['language' => 'en_US']);
	languageViewCheck($read()['body']['data']['meta']['code'] === 'en_US', 'The account language did not win.');
	$appearance->change($appearance->read()['revision'], ['language' => 'de_DE']);
	languageViewCheck($read()['body']['data']['meta']['code'] === 'de_DE', 'The account German did not apply.');
} finally {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $item) {
		$item->isDir() ? rmdir($item->getPathname()) : unlink($item->getPathname());
	}
	rmdir($root);
}
echo "LanguageView: bundle, ETag, 304, lang query and language order are correct.\n";
