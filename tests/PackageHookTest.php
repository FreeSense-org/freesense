<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Firewall\Activation\FsFilterRuntime;
use FreeSense\Firewall\Activation\PolicyPreview;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Activation\ServiceRules;
use FreeSense\Firewall\Automatic\DefaultRuleLogging;
use FreeSense\Firewall\Automatic\PackageHook;
use FreeSense\Firewall\Packages\PackageHookDeclaration;
use FreeSense\Firewall\Packages\PackageHookSettings;
use FreeSense\Http\Packages\PackageRegistration;

/*
 * The firewall hook of Optional Packages (planning/package-pf-hook.md): declaration grammar, operator settings, the compiled
 * blocks, redirects and passes (golden text), journal round trip, tampering, engine table ownership and the service apply part.
 */
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/FakePfFacts.php';

function hookCheck(bool $ok, string $what): void {
	if (!$ok) throw new RuntimeException("Unexpected package hook result: $what");
}

function hookRefused(callable $operation, string $what): void {
	try {
		$operation();
	} catch (InvalidArgumentException | DomainException) {
		return;
	}
	throw new RuntimeException("Accepted: $what");
}

function hookRemove(string $path): void {
	foreach (glob($path . '/{,.}*', GLOB_BRACE) ?: [] as $entry) {
		if (in_array(basename($entry), ['.', '..'], true)) continue;
		is_dir($entry) ? hookRemove($entry) : unlink($entry);
	}
	@rmdir($path);
}

/** A synthetic appliance with LAN em0 and OPT1 em2, and the stored operator choices. */
function hookDocument(array|string $settings = []): DOMDocument {
	$json = is_string($settings) ? $settings : json_encode($settings, JSON_THROW_ON_ERROR);
	$store = $json === '' || $json === '[]' ? '' : '<installedpackages><pfhook>' . htmlspecialchars($json, ENT_XML1) . '</pfhook></installedpackages>';
	return ConfigurationDocument::parse('<freesense format="2.0"><system><hostname>fw</hostname></system><interfaces>'
		. '<lan><enable/><if>em0</if><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet></lan>'
		. '<opt1><enable/><if>em2</if><descr>Guests</descr><ipaddr>10.9.0.1</ipaddr><subnet>24</subnet></opt1></interfaces>' . $store . '</freesense>');
}

function hookRegistration(string $prefix, string $id, array $hook): void {
	$directory = "$prefix/share/FreeSense/web-packages";
	@mkdir($directory, 0700, true);
	$provider = 'FreeSense\\Packages\\Hookdemo\\' . 'Page';
	file_put_contents("$directory/$id.json", json_encode(['id' => $id, 'title' => ucfirst($id), 'provider' => $provider, 'pageGrant' => 'page-' . $id,
		'area' => "packages.$id", 'operations' => new stdClass(), 'pfHook' => $hook], JSON_THROW_ON_ERROR));
}

$shield = ['tables' => ['block' => ['maxEntries' => 500], 'watch' => new stdClass()],
	'blocks' => [['table' => 'block', 'direction' => 'both', 'family' => 'inet'], ['table' => 'watch', 'direction' => 'in', 'family' => 'any']],
	'redirects' => ['dns' => ['protocol' => 'udp', 'ports' => [53], 'family' => 'inet', 'toPort' => 5353]]];
$gate = ['redirects' => ['web' => ['protocol' => 'tcp', 'ports' => [443, 80], 'family' => 'inet', 'toPort' => 3129],
	'web6' => ['protocol' => 'tcp', 'ports' => [80], 'family' => 'inet6', 'toPort' => 3130]]];

// ---- The declaration grammar --------------------------------------------------------------------------------------------------
$parsed = PackageHookDeclaration::parse('shield', json_decode(json_encode($shield)));
hookCheck($parsed['tables'] === ['block' => 500, 'watch' => 10000] && $parsed['redirects']['dns']['to_port'] === 5353
	&& count($parsed['blocks']) === 2, 'declaration canonical form');
hookCheck(PackageHookDeclaration::parse('gate', $gate)['redirects']['web']['ports'] === [80, 443], 'ports sorted');
$base = fn(array $change) => array_replace_recursive($shield, $change);
foreach ([
	'unknown key' => ['rules' => ['pass all']],
	'table name with a dash' => ['tables' => ['bad-name' => []]],
	'table name upper case' => ['tables' => ['Bad' => []]],
	'entries over the cap' => ['tables' => ['block' => ['maxEntries' => 100001]]],
	'entries zero' => ['tables' => ['block' => ['maxEntries' => 0]]],
	'block of an undeclared table' => ['blocks' => [1 => ['table' => 'other', 'direction' => 'in', 'family' => 'any']]],
	'block direction' => ['blocks' => [0 => ['direction' => 'sideways']]],
	'block family' => ['blocks' => [0 => ['family' => 'ip4']]],
	'block with extra pf text' => ['blocks' => [0 => ['to' => 'any']]],
	'redirect to a privileged local port' => ['redirects' => ['dns' => ['toPort' => 80]]],
	'redirect port zero' => ['redirects' => ['dns' => ['ports' => [0]]]],
	'redirect protocol' => ['redirects' => ['dns' => ['protocol' => 'icmp']]],
	'redirect family' => ['redirects' => ['dns' => ['family' => 'any']]],
	'redirect id' => ['redirects' => ['DNS;' => ['protocol' => 'udp', 'ports' => [53], 'family' => 'inet', 'toPort' => 5353]]],
] as $what => $change) {
	hookRefused(static fn() => PackageHookDeclaration::parse('shield', $base($change)), $what);
}
hookRefused(static fn() => PackageHookDeclaration::parse('shield', []), 'an empty hook');
hookRefused(static fn() => PackageHookDeclaration::parse('shield', ['tables' => ['a' => []], 'blocks' => [['table' => 'a', 'direction' => 'in', 'family' => 'any'],
	['table' => 'a', 'direction' => 'both', 'family' => 'any']]]), 'in and both for one table');
hookRefused(static fn() => PackageHookDeclaration::parse('a-very-long-package-identifier', $shield), 'a package id over 24 bytes');
hookRefused(static fn() => PackageHookDeclaration::parse('shield', ['redirects' => ['a' => ['protocol' => 'tcp', 'ports' => range(1, 9), 'family' => 'inet', 'toPort' => 4000]]]), 'nine ports');
hookCheck(PackageHookDeclaration::tableName('shield', 'block') === PackageHookDeclaration::tableName('shield', 'block')
	&& PackageHookDeclaration::tableName('shield', 'block') !== PackageHookDeclaration::tableName('shield', 'watch')
	&& strlen(PackageHookDeclaration::tableName('a-b', 'c')) === 29 && PackageHookDeclaration::ownTable(PackageHookDeclaration::tableName('a', 'b'))
	&& !PackageHookDeclaration::ownTable('sshguard') && !PackageHookDeclaration::ownTable('fs20a_' . str_repeat('0', 24)), 'names are derived, fixed prefix, below 31 bytes');
hookCheck(strlen(PackageHookDeclaration::label(str_repeat('a', 24), str_repeat('b', 16), 'out')) <= 63, 'label fits pf');

// ---- The registration carries and validates the hook --------------------------------------------------------------------------
$prefix = sys_get_temp_dir() . '/freesense-pfhook-' . bin2hex(random_bytes(6));
mkdir($prefix, 0700);
register_shutdown_function(static fn() => hookRemove($prefix));
hookRegistration($prefix, 'shield', $shield);
hookRegistration($prefix, 'gate', $gate);
hookRegistration($prefix, 'broken', ['tables' => ['x' => []], 'blocks' => [['table' => 'nope', 'direction' => 'in', 'family' => 'any']]]);
$installed = PackageRegistration::installed($prefix);
hookCheck(isset($installed['shield'], $installed['gate']) && !isset($installed['broken']) && $installed['shield']->pfHook['tables']['block'] === 500,
	'a bad declaration refuses the whole registration: ' . implode(',', array_keys($installed)));
putenv("FREESENSE_PACKAGE_PREFIX=$prefix");

// ---- Settings --------------------------------------------------------------------------------------------------------------------
$empty = PackageHookSettings::fromDocument(hookDocument());
hookCheck($empty->packages === [], 'no settings, no hook');
$settings = $empty->with('shield', $installed['shield']->pfHook, true, ['dns' => ['lan']], ['lan', 'opt1'])
	->with('gate', $installed['gate']->pfHook, true, ['web' => ['opt1', 'lan'], 'web6' => []], ['lan', 'opt1']);
hookCheck($settings->packages['gate']['redirects'] === ['web' => ['lan', 'opt1']], 'interfaces sorted, empty selection dropped');
$doc = hookDocument();
$settings->write($doc);
hookCheck(PackageHookSettings::fromDocument($doc)->packages === $settings->packages, 'settings round trip');
$settings->without('gate')->without('shield')->write($doc);
hookCheck(PackageHookSettings::fromDocument($doc)->packages === [] && (new DOMXPath($doc))->query('/freesense/installedpackages/pfhook')->length === 0, 'settings removed');
hookRefused(static fn() => $empty->with('shield', $installed['shield']->pfHook, true, ['dns' => ['wan']], ['lan', 'opt1']), 'an unassigned role');
hookRefused(static fn() => $empty->with('shield', $installed['shield']->pfHook, true, ['other' => ['lan']], ['lan']), 'an undeclared redirect');
foreach (['{"shield":{"enable":true}}', '{"shield":{"enable":1,"redirects":[]}}', '{"shield":{"enable":true,"redirects":{"dns":[]}}}',
	'{"shield":{"enable":true,"redirects":{"dns":["wan"]}}}', '{"shield":{"enable":true,"redirects":{"dns":["em0"]}}}', '{"SHIELD;":{"enable":true,"redirects":[]}}',
	'[]x', '{"shield":{"enable":true,"redirects":{"dns":["lan"]},"x":1}}'] as $bad) {
	hookRefused(static fn() => PackageHookSettings::fromJson($bad), $bad);
}

// ---- The compiled policy: golden text -----------------------------------------------------------------------------------------
$all = ['shield' => ['enable' => true, 'redirects' => ['dns' => ['lan']]],
	'gate' => ['enable' => true, 'redirects' => ['web' => ['lan', 'opt1']]]];
$candidate = SavedCandidate::fromDocument(hookDocument($all));
$text = $candidate->text;
$golden = __DIR__ . '/fixtures/package-hook/two-packages.conf';
if (getenv('FREESENSE_WRITE_GOLDEN') === '1') file_put_contents($golden, $text);
hookCheck($text === (string)file_get_contents($golden), "golden text differs:\n$text");
hookCheck($candidate->packageHook !== null && $candidate->input()['package_hook'] === $candidate->packageHook->input, 'journaled input');
$blockT = PackageHookDeclaration::tableName('shield', 'block');
$watchT = PackageHookDeclaration::tableName('shield', 'watch');
hookCheck(str_contains($text, "block drop in quick inet from <$blockT> to any label \"fs:pkg-shield-block-in\"\n")
	&& str_contains($text, "block drop out quick inet from any to <$blockT> label \"fs:pkg-shield-block-out\"\n")
	&& str_contains($text, "block drop in quick from <$watchT> to any label \"fs:pkg-shield-watch-in\"\n"), 'block rules');
hookCheck(!str_contains($text, "table <$blockT>") && $candidate->packageHook->tables() === [$blockT, $watchT], 'package tables are referenced, never declared');
$tag = PackageHookDeclaration::tag('shield', 'dns');
hookCheck(str_contains($text, "rdr on em0 inet proto udp from any to ! (em0) port 53 tag $tag -> 127.0.0.1 port 5353\n")
	&& str_contains($text, 'rdr on em0 inet proto tcp from any to ! (em0) port { 80 443 } tag ' . PackageHookDeclaration::tag('gate', 'web') . " -> 127.0.0.1 port 3129\n")
	&& str_contains($text, 'rdr on em2 inet proto tcp from any to ! (em2) port { 80 443 } tag')
	&& !str_contains($text, 'rdr on em2 inet proto udp'), 'redirects, only on the chosen interfaces');
hookCheck(str_contains($text, "pass in on em0 inet proto udp from any to 127.0.0.1 port 5353 tagged $tag keep state label \"fs:pkg-shield-dns\"\n")
	&& !str_contains($text, 'pass in quick on em0 inet proto udp from any to 127.0.0.1'), 'the pass needs the tag and is not quick');
hookCheck(substr_count($candidate->packageHook->redirects(), "\n") === 3 && $candidate->packageHook->nativeRedirectCount() === 5, 'redirect count');
// Positions: default deny and loopback, then the blocks, then the passes; the redirects are translation rules before them.
$deny = strpos($text, "block drop all\n");
$loop = strpos($text, PolicyPreview::LOOPBACK . "\n");
$block = strpos($text, 'fs:pkg-shield-block-in');
$pass = strpos($text, 'fs:pkg-shield-dns');
hookCheck(strpos($text, 'rdr on em0') < $deny && $deny < $loop && $loop < $block && $block < $pass, 'ruleset order');

// ---- The journal restores the same text; tampering is refused ----------------------------------------------------------------------
$restored = SavedCandidate::fromInput($candidate->ruleRevision, $candidate->natRevision, $candidate->input());
hookCheck($restored->text === $text && $restored->packageHook->input === $candidate->packageHook->input, 'journal round trip');
$candidate->requireAssignments(hookDocument($all));
$withoutHook = SavedCandidate::fromDocument(hookDocument());
hookRefused(static fn() => $withoutHook->requireAssignments(hookDocument($all)), 'replay without a newly enabled hook');
hookRefused(static fn() => $candidate->requireAssignments(hookDocument(['shield' => ['enable' => true, 'redirects' => ['dns' => ['opt1']]]])), 'moved interface');
$input = $candidate->packageHook->input;
$mutate = static function (callable $change) use ($input): array {
	$copy = $input;
	$change($copy);
	return $copy;
};
foreach ([
	'rule text in a device' => $mutate(static function (array &$i): void { $i['packages']['shield']['redirects']['dns']['devices'] = ['em0 any; pass all']; }),
	'no devices' => $mutate(static function (array &$i): void { $i['packages']['shield']['redirects']['dns']['devices'] = []; }),
	'an extra key' => $mutate(static function (array &$i): void { $i['packages']['shield']['redirects']['dns']['rule'] = 'pass all'; }),
	'a local port below 1024' => $mutate(static function (array &$i): void { $i['packages']['shield']['redirects']['dns']['to_port'] = 22; }),
	'a package id with pf text' => $mutate(static function (array &$i): void { $i['packages']['x" any'] = $i['packages']['shield']; }),
	'a block on an undeclared table name' => $mutate(static function (array &$i): void { $i['packages']['shield']['blocks'][0]['table'] = "a b"; }),
	'no packages' => ['packages' => []],
	'extra top key' => $mutate(static function (array &$i): void { $i['raw'] = 'pass all'; }),
	'two redirects on one port' => $mutate(static function (array &$i): void { $i['packages']['gate']['redirects']['web']['ports'] = [53]; $i['packages']['gate']['redirects']['web']['protocol'] = 'udp'; }),
] as $what => $bad) {
	hookRefused(static fn() => PackageHook::fromInput($bad), $what);
}

// ---- Not installed, not enabled, nothing chosen: fail closed -------------------------------------------------------------------------
hookCheck(SavedCandidate::fromDocument(hookDocument())->packageHook === null && !str_contains(SavedCandidate::fromDocument(hookDocument())->text, 'fspk_'), 'no settings, unchanged policy');
hookCheck(PackageHook::fromDocument(hookDocument(['shield' => ['enable' => false, 'redirects' => []]])) === null, 'disabled package');
hookRefused(static fn() => PackageHook::fromDocument(hookDocument(['ghost' => ['enable' => true, 'redirects' => []]])), 'an enabled package that was never registered, with no saved declaration');
hookRefused(static fn() => PackageHook::fromDocument(hookDocument(['broken' => ['enable' => true, 'redirects' => []]])), 'an enabled package with an invalid registration and no saved declaration');
hookCheck(PackageHook::fromDocument(hookDocument(['gate' => ['enable' => true, 'redirects' => []]])) === null, 'a package that only redirects, with no interface chosen');
hookRefused(static fn() => PackageHook::fromDocument(hookDocument(['gate' => ['enable' => true, 'redirects' => ['web' => ['opt7']]]])), 'an interface that is not assigned');
hookRefused(static fn() => PackageHook::fromDocument(hookDocument(['gate' => ['enable' => true, 'redirects' => ['nope' => ['lan']]]])), 'a redirect the package no longer declares');
hookRegistration($prefix, 'twin', ['redirects' => ['dns' => ['protocol' => 'udp', 'ports' => [53], 'family' => 'inet', 'toPort' => 5400]]]);
hookRefused(static fn() => PackageHook::fromDocument(hookDocument(['shield' => ['enable' => true, 'redirects' => ['dns' => ['lan']]],
	'twin' => ['enable' => true, 'redirects' => ['dns' => ['lan']]]])), 'two packages redirecting UDP 53 on one interface');
hookCheck(PackageHook::fromDocument(hookDocument(['shield' => ['enable' => true, 'redirects' => ['dns' => ['lan']]],
	'twin' => ['enable' => true, 'redirects' => ['dns' => ['opt1']]]])) !== null, 'the same port on other interfaces is fine');

// ---- An enabled package whose registration is missing keeps its saved block rules (fail closed) -----------------------------------
$saved = $empty->with('shield', $installed['shield']->pfHook, true, ['dns' => ['lan']], ['lan', 'opt1']);
$savedDoc = hookDocument();
$saved->write($savedDoc);
$whole = PackageHook::fromDocument($savedDoc);
$confirmedText = SavedCandidate::fromDocument($savedDoc)->text;
$noPackages = sys_get_temp_dir() . '/freesense-pfhook-none-' . bin2hex(random_bytes(6));
mkdir($noPackages, 0700);
register_shutdown_function(static fn() => hookRemove($noPackages));
putenv("FREESENSE_PACKAGE_PREFIX=$noPackages");
hookCheck(PackageHook::unregistered($savedDoc) === ['shield'], 'the operator is told which hook runs without its registration');
$kept = PackageHook::fromDocument($savedDoc);
hookCheck($kept !== null && $kept->input === $whole->input && $kept->blocks() === $whole->blocks() && $kept->tables() === $whole->tables(), 'a missing registration keeps the same block rules and tables');
hookCheck(SavedCandidate::fromDocument($savedDoc)->text === $confirmedText && str_contains($confirmedText, 'fs:pkg-shield-block-in'), 'the compiled policy is unchanged when the registration is gone');
$journaled = SavedCandidate::fromInput($candidate->ruleRevision, $candidate->natRevision, SavedCandidate::fromDocument($savedDoc)->input());
$journaled->requireAssignments($savedDoc);
hookCheck(true, 'the replay accepts the kept hook');
$after = ServiceRules::saved($savedDoc, SavedCandidate::fromDocument(hookDocument()), ServiceRules::PACKAGE_HOOK);
hookCheck($after->packageHook?->input === $whole->input, 'a service apply keeps it too');
hookCheck(PackageHook::fromDocument(hookDocument(['shield' => ['enable' => false, 'redirects' => []]])) === null, 'turning the hook off removes it');
$gone = hookDocument();
$saved->without('shield')->write($gone);
hookCheck(PackageHook::fromDocument($gone) === null && PackageHook::unregistered($gone) === [], 'removing the choices removes the hook');
// The saved declaration is validated like a registration: a tampered one is refused, not compiled.
$tampered = json_decode(json_encode($saved->packages), true);
$tampered['shield']['declaration']['blocks'][0]['table'] = 'a b';
hookRefused(static fn() => PackageHookSettings::fromJson(json_encode($tampered)), 'a tampered saved declaration');
$tampered = json_decode(json_encode($saved->packages), true);
$tampered['shield']['declaration']['redirects']['dns']['to_port'] = 22;
hookRefused(static fn() => PackageHookSettings::fromJson(json_encode($tampered)), 'a saved declaration redirecting to a privileged port');
putenv("FREESENSE_PACKAGE_PREFIX=$prefix");
// Logging of the default block and pass follows the setting.
$log = $candidate->packageHook->blocks(new DefaultRuleLogging(true, false));
hookCheck(str_contains($log, 'block drop in log quick inet from <'), 'default block logging');

// ---- The no-LAN shortcut also carries the blocks ---------------------------------------------------------------------------------
$rev = str_repeat('a', 64);
$bare = SavedCandidate::fromInput($rev, $rev, ['lan' => null, 'rules' => [], 'nat' => null, 'package_hook' => $input]);
hookCheck(str_contains($bare->text, 'fs:pkg-shield-block-in') && str_contains($bare->text, 'rdr on em0'), 'policy without a LAN');

// ---- The service apply part: only the hook changes ----------------------------------------------------------------------------------
$confirmed = SavedCandidate::fromDocument(hookDocument());
$after = ServiceRules::saved(hookDocument($all), $confirmed, ServiceRules::PACKAGE_HOOK);
hookCheck($after->packageHook?->input === $candidate->packageHook->input && $after->text === $text, 'service apply compiles the saved hook');
hookCheck(ServiceRules::retainsApproval($confirmed, $after), 'a hook change keeps the approval of the rules');
hookCheck(ServiceRules::saved(hookDocument(), $after, ServiceRules::PACKAGE_HOOK)->packageHook === null, 'disabling removes the hook');
hookCheck(ServiceRules::saved(hookDocument($all), $after, ServiceRules::PACKAGE_HOOK) === $after, 'unchanged hook, same candidate');
$kept = $after->closedLeasePolicy();
hookCheck($kept->packageHook?->input === $after->packageHook->input, 'derived candidates keep the hook');

// ---- The engine: package tables are externally owned, redirects are counted, devices must exist ---------------------------------------
$facts = new FakePfFacts();
$owned = 'fs20a_' . str_repeat('0', 24);
$facts->tables = [['name' => $owned, 'anchor' => '', 'flags' => ['const', 'active']], ['name' => $blockT, 'anchor' => '', 'flags' => ['persist', 'active', 'referenced']],
	['name' => $watchT, 'anchor' => '', 'flags' => ['persist']]];
$runtime = new FsFilterRuntime(facts: $facts);
$flags = (new ReflectionMethod($runtime, 'tableFlags'))->invoke($runtime);
hookCheck(array_keys($flags) === [$owned], 'package tables are out of the drift readback: ' . json_encode($flags));
$facts->tables = [['name' => 'fspk_' . str_repeat('0', 23), 'anchor' => '', 'flags' => ['persist']]];
hookRefused(static fn() => (new ReflectionMethod($runtime, 'tableFlags'))->invoke($runtime), 'a table with the prefix but a foreign name');
$facts->tables = [['name' => $blockT, 'anchor' => 'other', 'flags' => ['persist']]];
hookRefused(static fn() => (new ReflectionMethod($runtime, 'tableFlags'))->invoke($runtime), 'a package table inside an anchor');
$plainCount = FsFilterRuntime::canonicalLineCount(SavedCandidate::fromDocument(hookDocument()));
hookCheck(FsFilterRuntime::canonicalLineCount($candidate) === $plainCount + 5 + 3 + 3, 'canonical line count includes the hook lines (5 expanded rdr, 3 blocks, 3 passes)');
$candidate->packageHook->requireDevices(['em0' => 1, 'em2' => 1]);
hookRefused(static fn() => $candidate->packageHook->requireDevices(['em0' => 1]), 'an absent redirect interface');
$source = (string)file_get_contents(dirname(__DIR__) . '/src/usr/local/FreeSense/lib/Firewall/Activation/FsFilterRuntime.php');
hookCheck(str_contains($source, "['-t', \$table, '-T', 'add']") && !str_contains($source, "'flush'"), 'the engine only creates package tables empty');

echo "Package hook: OK\n";
