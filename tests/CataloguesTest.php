<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Language\Catalogues;

/* Finding, merging, discovering and caching the language files under an injected base directory. */
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function cataloguesCheck(bool $ok, string $message): void { if (!$ok) throw new RuntimeException($message); }
function cataloguesFile(string $base, string $owner, string $code, array $entries, ?array $meta = null): string {
	$tag = str_replace('_', '-', $code);
	$meta ??= ['code' => $code, 'tag' => $tag, 'name' => "Language $code", 'native' => "Native $code", 'plural' => 'one_other', 'version' => 1];
	@mkdir("$base/$owner", 0700, true);
	file_put_contents("$base/$owner/$code.json", json_encode(['_meta' => $meta] + $entries, JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR));
	return "$base/$owner/$code.json";
}

$base = realpath(sys_get_temp_dir()) . '/fs-catalogues-' . bin2hex(random_bytes(6));
mkdir($base, 0700);
try {
	$none = new Catalogues("$base/missing");
	cataloguesCheck($none->owners() === [] && $none->files('de_DE') === [] && $none->load('de_DE') === null
		&& array_keys($none->available()) === ['en_US'] && $none->available()['en_US']['native'] === 'English', 'A missing base directory is an English-only system.');

	$core = cataloguesFile($base, 'core', 'de_DE', ['Save' => 'Speichern', 'Cancel' => 'Abbrechen']);
	$fleet = cataloguesFile($base, 'fleet', 'de_DE', ['Save' => 'Sichern (Fleet)', 'Enroll' => 'Aufnehmen']);
	cataloguesFile($base, 'avahi', 'de_DE', ['Browse' => 'Durchsuchen']);
	cataloguesFile($base, 'core', 'fr_FR', ['Save' => 'Enregistrer'], ['code' => 'fr_FR', 'tag' => 'fr-FR', 'name' => 'French', 'native' => 'Français', 'plural' => 'french', 'version' => 1]);
	cataloguesFile($base, 'fleet', 'it_IT', ['Enroll' => 'Iscrivere']);
	$catalogues = new Catalogues($base);
	cataloguesCheck($catalogues->owners() === ['core', 'avahi', 'fleet'], 'Owners are core first, then by name.');
	cataloguesCheck($catalogues->files('de_DE') === [$core, "$base/avahi/de_DE.json", $fleet], 'Files are in merge order.');
	foreach (['../de_DE', 'de', 'DE_de', 'de_DE.json', "de_DE\0", ''] as $bad) {
		cataloguesCheck($catalogues->files($bad) === [] && $catalogues->load($bad) === null, 'An invalid code reached the file system.');
	}

	// Core first; another owner never overrides an existing key.
	$german = $catalogues->load('de_DE');
	cataloguesCheck($german->entries === ['Save' => 'Speichern', 'Cancel' => 'Abbrechen', 'Browse' => 'Durchsuchen', 'Enroll' => 'Aufnehmen']
		&& $german->meta['native'] === 'Native de_DE', 'Merge precedence: core wins and the others add keys.');
	cataloguesCheck($catalogues->load('xx_XX') === null, 'A language without files is null.');

	// Discovery from _meta: English first, then every language that has a valid file.
	$languages = $catalogues->available();
	cataloguesCheck(array_keys($languages) === ['en_US', 'de_DE', 'fr_FR', 'it_IT'] && $languages['fr_FR']['native'] === 'Français'
		&& $languages['fr_FR']['plural'] === 'french' && $languages['de_DE']['tag'] === 'de-DE', 'Discovery did not follow _meta.');

	// A bad or mislabelled package file is skipped, not fatal, and reported.
	file_put_contents("$base/fleet/de_DE.json", '{"broken":');
	cataloguesFile($base, 'zeta', 'fr_FR', ['Other' => 'Autre'], ['code' => 'de_DE', 'tag' => 'de-DE', 'name' => 'x', 'native' => 'x', 'plural' => 'one_other', 'version' => 1]);
	clearstatcache();
	cataloguesCheck($catalogues->load('de_DE')->entries === ['Save' => 'Speichern', 'Cancel' => 'Abbrechen', 'Browse' => 'Durchsuchen'], 'A broken file took the language down.');
	cataloguesCheck($catalogues->load('fr_FR')->entries === ['Save' => 'Enregistrer'], 'A file whose _meta.code differs was merged.');
	cataloguesCheck(isset($catalogues->problems()["$base/fleet/de_DE.json"], $catalogues->problems()["$base/zeta/fr_FR.json"]) && count($catalogues->problems()) === 2, 'Problems were not reported.');

	// Only a language whose every file fails disappears from the list.
	file_put_contents($core, '{"broken":');
	file_put_contents("$base/avahi/de_DE.json", '{"broken":');
	cataloguesCheck(!isset($catalogues->available()['de_DE']) && $catalogues->load('de_DE') === null, 'A language with no valid file is still listed.');

	// Cache keyed by file times: unchanged files are not read again, a changed file is.
	$cached = new Catalogues($base);
	$first = $cached->load('fr_FR');
	cataloguesCheck($cached->load('fr_FR') === $first, 'An unchanged language was rebuilt.');
	$path = "$base/core/fr_FR.json";
	$modified = filemtime($path);
	file_put_contents($path, str_replace('Enregistrer', 'Sauvegarde nouvelle', file_get_contents($path)));
	touch($path, $modified);
	cataloguesCheck($cached->load('fr_FR')->entries['Save'] === 'Sauvegarde nouvelle', 'A change with the same time and a new size went unnoticed.');
	$sameSize = str_replace('Sauvegarde nouvelle', 'Sauvegarde Nouvelle', file_get_contents($path));
	file_put_contents($path, $sameSize);
	touch($path, $modified);
	cataloguesCheck($cached->load('fr_FR')->entries['Save'] === 'Sauvegarde nouvelle', 'Same size and time must reuse the cache (documented limit).');
	touch($path, $modified + 100);
	cataloguesCheck($cached->load('fr_FR')->entries['Save'] === 'Sauvegarde Nouvelle', 'A new modification time did not reload the file.');
	cataloguesFile($base, 'late', 'fr_FR', ['Late' => 'Tard']);
	cataloguesCheck(isset($cached->load('fr_FR')->entries['Late']) && $cached->load('fr_FR')->entries['Save'] === 'Sauvegarde Nouvelle', 'A newly installed owner was not picked up.');
	cataloguesFile($base, 'core', 'es_ES', ['Save' => 'Guardar']);
	cataloguesCheck(array_keys($cached->available()) === ['en_US', 'es_ES', 'fr_FR', 'it_IT'], 'A newly installed language was not discovered.');
	unlink("$base/core/es_ES.json");
	cataloguesCheck(!isset($cached->available()['es_ES']), 'A removed language is still listed.');

	// Symbolic links and odd directory names are ignored.
	if (@symlink("$base/late", "$base/linked")) {
		cataloguesCheck(!in_array('linked', $cached->owners(), true), 'A linked owner directory was followed.');
	}
	mkdir("$base/Bad Owner");
	cataloguesFile($base, 'Bad_Owner', 'fr_FR', ['Evil' => 'x']);
	cataloguesCheck(!in_array('Bad_Owner', $cached->owners(), true) && !isset($cached->load('fr_FR')->entries['Evil']), 'An invalid owner name was read.');
} finally {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($base, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $item) {
		$item->isLink() || $item->isFile() ? unlink($item->getPathname()) : rmdir($item->getPathname());
	}
	rmdir($base);
}
echo "Catalogues: merge, discovery, problems and the file-time cache behave as specified.\n";
