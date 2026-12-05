<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/*
 * The save path of a package's firewall hook (PackageHookChange): validated against the declaration, committed with the
 * settings, then only the hook is loaded into the confirmed policy; unapplied firewall drafts stay drafts, and a caller
 * without the grant changes nothing.
 */

use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Firewall\Packages\PackageHookChange;
use FreeSense\Firewall\Packages\PackageHookDeclaration;
use FreeSense\Firewall\Packages\PackageHookSettings;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/fixtures/TestPacketFilter.php';

function changeCheck(bool $ok, string $what): void {
	if (!$ok) throw new RuntimeException("Unexpected package hook change result: $what");
}

function changeRemove(string $path): void {
	foreach (glob($path . '/{,.}*', GLOB_BRACE) ?: [] as $entry) {
		if (in_array(basename($entry), ['.', '..'], true)) continue;
		is_dir($entry) ? changeRemove($entry) : unlink($entry);
	}
	@rmdir($path);
}

$dir = sys_get_temp_dir() . '/freesense-hook-change-' . bin2hex(random_bytes(6));
mkdir("$dir/prefix/share/FreeSense/web-packages", 0700, true);
register_shutdown_function(static fn() => changeRemove($dir));
foreach (['gate' => ['redirects' => ['web' => ['protocol' => 'tcp', 'ports' => [80, 443], 'family' => 'inet', 'toPort' => 3129]]],
	'shield' => ['tables' => ['block' => []], 'blocks' => [['table' => 'block', 'direction' => 'both', 'family' => 'any']],
		'redirects' => ['web' => ['protocol' => 'tcp', 'ports' => [80], 'family' => 'inet', 'toPort' => 3130]]]] as $id => $hook) {
	file_put_contents("$dir/prefix/share/FreeSense/web-packages/$id.json", json_encode(['id' => $id, 'title' => ucfirst($id), 'provider' => 'FreeSense\\Packages\\Demo\\Page',
		'pageGrant' => "page-$id", 'area' => "packages.$id", 'operations' => new stdClass(), 'pfHook' => $hook], JSON_THROW_ON_ERROR));
}
putenv("FREESENSE_PACKAGE_PREFIX=$dir/prefix");
mkdir("$dir/config", 0700);
$store = new ConfigurationStore("$dir/config");
$store->save('<freesense format="2.0"><system><hostname>fw</hostname></system><interfaces>'
	. '<lan><enable/><if>em0</if><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet></lan>'
	. '<opt1><enable/><if>em2</if><ipaddr>10.9.0.1</ipaddr><subnet>24</subnet></opt1>'
	. '<wan><enable/><if>em1</if><ipaddr>198.51.100.2</ipaddr><subnet>24</subnet><upstream4>198.51.100.1</upstream4></wan></interfaces></freesense>');
$rules = new StoredPolicy($store);
$rules->replace($rules->read()['revision'], [['enabled' => true, 'action' => 'pass', 'source' => '192.0.2.10', 'destination' => 'any']]);
$kernel = new TestPacketFilter();
$engine = static fn(): PolicyActivation => new PolicyActivation($store, new ActivationJournal("$dir/config"), $kernel);
$text = static fn(): string => (new ActivationJournal("$dir/config"))->read()['current']['candidate']->text;
$allow = static function (DOMDocument $doc): void {};
$engine()->apply($engine()->status()['configured_sha256']);
$rules->replace($rules->read()['revision'], [...$rules->read()['rules'], ['enabled' => true, 'action' => 'pass', 'source' => '192.0.2.99', 'destination' => 'any']]);

$loads = $kernel->loads;
$r = PackageHookChange::save($store, $allow, 'gate', true, ['web' => ['lan']], $engine());
changeCheck($r === null && $kernel->loads === $loads + 1, 'the hook is loaded: ' . (string)$r . " loads " . $kernel->loads);
$tag = PackageHookDeclaration::tag('gate', 'web');
changeCheck(str_contains($text(), "rdr on em0 inet proto tcp from any to ! (em0) port { 80 443 } tag $tag -> 127.0.0.1 port 3129")
	&& !str_contains($text(), '192.0.2.99') && str_contains($text(), '192.0.2.10'), "only the hook is loaded, not the draft:\n" . $text());
changeCheck(PackageHookSettings::fromDocument($store->document())->packages['gate']['redirects'] === ['web' => ['lan']], 'settings saved');
changeCheck((new ActivationJournal("$dir/config"))->read()['current']['candidate']->input()['package_hook']['packages']['gate']['redirects']['web']['devices'] === ['em0'], 'journaled');
changeCheck($engine()->status()['active_sha256'] !== $engine()->status()['configured_sha256'], 'the firewall draft is still offered to Apply Changes');

// An unchanged save loads nothing.
$loads = $kernel->loads;
changeCheck(PackageHookChange::save($store, $allow, 'gate', true, ['web' => ['lan']], $engine()) === null && $kernel->loads === $loads, 'unchanged hook, no load');

// A second package on the same port and interface is refused before anything is written; another interface is fine.
$before = $store->read();
try {
	PackageHookChange::save($store, $allow, 'shield', true, ['web' => ['lan']], $engine());
	changeCheck(false, 'two packages on port 80 accepted');
} catch (InvalidArgumentException) {
}
changeCheck($store->read() === $before, 'a refused save writes nothing');
changeCheck(PackageHookChange::save($store, $allow, 'shield', true, ['web' => ['opt1']], $engine()) === null
	&& str_contains($text(), 'fs:pkg-shield-block-in') && str_contains($text(), 'rdr on em2 inet proto tcp from any to ! (em2) port 80 tag')
	&& str_contains($text(), 'rdr on em0 inet proto tcp from any to ! (em0) port { 80 443 }'), "both packages are active:\n" . $text());

// Unassigned interface, WAN, undeclared redirect, unknown package.
foreach ([['gate', ['web' => ['opt7']]], ['gate', ['web' => ['wan']]], ['gate', ['dns' => ['lan']]], ['ghost', ['web' => ['lan']]]] as [$package, $choice]) {
	try {
		PackageHookChange::save($store, $allow, $package, true, $choice, $engine());
		changeCheck(false, "accepted $package " . json_encode($choice));
	} catch (InvalidArgumentException) {
	}
}

// No grant, nothing happens.
$loads = $kernel->loads;
$before = $store->read();
try {
	PackageHookChange::save($store, static fn() => throw new DomainException('Revoked grant.'), 'gate', false, [], $engine());
	changeCheck(false, 'saved without the grant');
} catch (DomainException) {
}
changeCheck($store->read() === $before && $kernel->loads === $loads, 'the grant is checked before the write');

// Disabling and forgetting remove the rules, again without the draft.
changeCheck(PackageHookChange::save($store, $allow, 'gate', false, [], $engine()) === null && !str_contains($text(), $tag)
	&& str_contains($text(), 'fs:pkg-shield-block-in'), 'disabled package is dropped');
changeCheck(PackageHookChange::forget($store, $allow, 'shield', $engine()) === null && !str_contains($text(), 'fspk_') && !str_contains($text(), '192.0.2.99'), "forgotten package is dropped:\n" . $text());
changeCheck(!isset((new ActivationJournal("$dir/config"))->read()['current']['candidate']->input()['package_hook']), 'no hook left in the journal');

echo "Package hook change: OK\n";
