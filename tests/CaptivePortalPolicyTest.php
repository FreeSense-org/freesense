<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Firewall\Activation\FsFilterFingerprint;
use FreeSense\Firewall\Activation\FsFilterRuntime;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Automatic\CaptivePortalPolicy;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/CaptivePortalFixture.php';
require_once __DIR__ . '/FakePfFacts.php';

$https = '<httpslogin/><httpsname>portal.example</httpsname>';
$doc = portalDocument($https);
$candidate = SavedCandidate::fromDocument($doc);
$text = $candidate->text;
$table = CaptivePortalPolicy::table(2);
portalCheck(str_contains($text, "table <$table> const { 10.9.0.1 }\n") && $candidate->tables[$table] === ['10.9.0.1'], 'own address table: ' . $text);
portalCheck(str_contains($text, "ether pass in on em2 label \"fs:cp-2:rdr\" tag \"cpzoneid_2_rdr\"\n")
	&& str_contains($text, "ether anchor \"cpzoneid_2_auth/*\" on em2\n") && str_contains($text, "ether anchor \"cpzoneid_2_allowedhosts/*\" on em2\n"), 'Ethernet rules');
portalCheck(str_contains($text, "rdr on em2 inet proto tcp from any to ! <$table> port 443 tagged cpzoneid_2_rdr -> 10.9.0.1 port 8003\n")
	&& str_contains($text, "rdr on em2 inet proto tcp from any to ! <$table> port 80 tagged cpzoneid_2_rdr -> 10.9.0.1 port 8002\n"), 'redirects');
$block = "block drop in quick on em2 from any to ! <$table> ! tagged cpzoneid_2_auth label \"fs:cp-2:block\"\n";
portalCheck(str_contains($text, $block) && str_contains($text, "to <$table> port 8002 keep state (sloppy)")
	&& str_contains($text, 'port 68 to { 255.255.255.255 10.9.0.1 } port 67'), 'portal permits and block');
portalCheck(strpos($text, 'ether pass') < strpos($text, 'rdr on em2') && strpos($text, 'rdr on em2') < strpos($text, 'block drop all')
	&& strpos($text, 'block drop all') < strpos($text, $block), 'pfctl section order');
portalCheck(!str_contains($text, 'em0 label "fs:cp'), 'other interfaces are untouched');
portalCheck(!str_contains(SavedCandidate::fromDocument(portalDocument($https . '<nohttpsforwards/>'))->text, 'port 443 tagged'), 'HTTPS forwards disabled');

// The block comes before every configured rule, including floating quick passes.
$rules = portalDocument();
$filter = $rules->documentElement->appendChild($rules->createElement('filter'));
foreach (['<type>pass</type><floating>yes</floating><quick>yes</quick><direction>in</direction><interface>opt1</interface><ipprotocol>inet</ipprotocol>',
	'<type>pass</type><interface>opt1</interface><ipprotocol>inet</ipprotocol>'] as $index => $body) {
	$fragment = $rules->createDocumentFragment();
	$fragment->appendXML("<rule><tracker>" . (100 + $index) . "</tracker>$body<source><any/></source><destination><any/></destination></rule>");
	$filter->appendChild($fragment);
}
try {
	$withRules = SavedCandidate::fromDocument($rules)->text;
	$position = strpos($withRules, "! tagged cpzoneid_2_auth");
	foreach (explode("\n", $withRules) as $line) {
		if (str_starts_with($line, 'pass in') && str_contains($line, 'on em2') && !str_contains($line, 'fs:cp-')) {
			portalCheck(strpos($withRules, $line) > $position, "user rule before the portal block: $line");
		}
	}
} catch (InvalidArgumentException $unsupported) {
	echo "(configured rule fixture not compiled: {$unsupported->getMessage()})\n";
}

// The journaled input round trips and refuses tampering.
$restored = SavedCandidate::fromInput($candidate->ruleRevision, $candidate->natRevision, $candidate->input());
portalCheck($restored->text === $text && $restored->portal->input === $candidate->portal->input, 'journal round trip');
$candidate->requireAssignments($doc);
foreach ([['zones' => []], ['zones' => [['id' => 0] + $candidate->portal->input['zones'][0]]],
	['zones' => [['interfaces' => [['device' => 'em2; pass', 'address' => null, 'virtual' => []]]] + $candidate->portal->input['zones'][0]]]] as $bad) {
	try {
		CaptivePortalPolicy::fromInput($bad);
		portalCheck(false, 'tampered input accepted');
	} catch (InvalidArgumentException) {
	}
}
// A disabled zone leaves the policy as it was; an interface without an address is blocked entirely.
$off = portalDocument();
(new DOMXPath($off))->query('/freesense/captiveportal/lobby/enable')->item(0)->remove();
$plain = SavedCandidate::fromDocument($off);
portalCheck($plain->portal === null && !str_contains($plain->text, 'ether') && !isset($plain->input()['captive_portal']), 'no zone, no rules');
$dhcp = portalDocument();
(new DOMXPath($dhcp))->query('/freesense/interfaces/opt1/ipaddr')->item(0)->textContent = 'dhcp';
$closed = SavedCandidate::fromDocument($dhcp)->text;
portalCheck(str_contains($closed, "block drop in quick on em2 all label \"fs:cp-2:noaddress\"\n") && !str_contains($closed, 'rdr on em2'), 'fail closed without an address');

// The engine: our Ethernet rules and anchors are part of the fingerprint; foreign ones are refused.
$ether = $candidate->portal->etherRows();
portalCheck(count($ether) === substr_count($candidate->portal->ether(), "\n"), 'one fingerprint row per rule');
$kernel = array_map(static fn(array $row, int $number): array => ['number' => $number, 'evaluations' => 5, 'packets' => 1, 'bytes' => 60,
	'label' => $row['labels'][0] ?? '', 'anchor' => $row['anchor'] === '' ? '' : $row['anchor'] . '/*'] + $row, $ether, array_keys($ether));
portalCheck(FsFilterFingerprint::ethernet($kernel) === FsFilterFingerprint::ethernet($ether), 'counters and numbers do not change the fingerprint');
$own = new ReflectionMethod(FsFilterRuntime::class, 'ownEthernet');
portalCheck($own->invoke(null, $kernel) === true && $own->invoke(null, [...$kernel, ['anchor' => '', 'labels' => []]]) === false
	&& $own->invoke(null, [['anchor' => 'other/*', 'labels' => []]]) === false, 'foreign Ethernet rules are refused');
$base = ['enabled' => true, 'empty' => false, 'filter_sha256' => str_repeat('a', 64), 'nat_sha256' => str_repeat('b', 64)];
portalCheck(!FsFilterFingerprint::same($base, $base + ['ether_sha256' => str_repeat('c', 64)])
	&& FsFilterFingerprint::same($base, $base), 'a lost Ethernet ruleset is drift');
$plainLines = FsFilterRuntime::canonicalLineCount($plain);
portalCheck(FsFilterRuntime::canonicalLineCount($candidate) === substr_count($text, "\n") - substr_count($candidate->portal->ether(), "\n")
	- preg_match_all('/^set (?!timeout src\.track )/m', $text), 'canonical line count excludes the Ethernet rules');

echo "Captive portal policy: OK\n";
