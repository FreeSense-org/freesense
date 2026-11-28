<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Firewall\Aliases\AddressAliases;
use FreeSense\Firewall\Aliases\AliasCatalog;
use FreeSense\Firewall\Aliases\AliasTables;
use FreeSense\Firewall\Activation\PolicyPreview;
use FreeSense\Firewall\Activation\SavedCandidate;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/fixtures/HostDefaultLines.php';

function checkAliasCandidate(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

$doc = ConfigurationDocument::parse('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if></lan></interfaces></freesense>');
foreach (['Staff' => ['192.0.2.12','2001:db8::ab'], 'Office' => ['@Staff'], 'Services' => ['2001:db8:1::/64','198.51.100.0/24']] as $name => $members) {
	AliasCatalog::Addresses->put($doc, AliasCatalog::Addresses->draft($doc)['revision'], $name, $members);
}
$firewall = $doc->documentElement->appendChild($doc->createElement('firewall'));
foreach (['inet','inet6'] as $position => $family) {
	$rule = $firewall->appendChild($doc->createElement('rule'));
	foreach (['id'=>str_repeat((string)($position + 1), 32),'enabled'=>'true','action'=>'pass','family'=>$family,
		'source'=>'@Office','destination'=>'@Services'] as $key => $value) {
		$rule->setAttribute($key, $value);
	}
}
$candidate = SavedCandidate::fromDocument($doc);
$old = $candidate->input();
$office = AliasTables::nativeName('Office');
$services = AliasTables::nativeName('Services');
checkAliasCandidate(count($candidate->tables) === 2 && !isset($old['tables']['Staff'])
	&& $candidate->tables[$office] === ['192.0.2.12','2001:db8::ab']
	&& str_contains($candidate->text, "table <$services> const { 198.51.100.0/24, 2001:db8:1::/64 }\n")
	&& substr_count($candidate->text, "from <$office> to <$services>") === 2, 'Referenced mixed-family roots did not render into PF.');
checkAliasCandidate((new PolicyPreview())->render($candidate->rules, 'em0', $old['tables']) === withoutHostDefaults($candidate->text),
	'CLI preview and the saved candidate must use identical operands and memberships.');
AliasCatalog::Addresses->put($doc, AliasCatalog::Addresses->draft($doc)['revision'], 'Staff', ['192.0.2.13','2001:db8::ac']);
$changed = SavedCandidate::fromDocument($doc);
checkAliasCandidate($candidate->text !== $changed->text && $candidate->rules === $changed->rules
	&& SavedCandidate::fromInput($candidate->ruleRevision, $candidate->natRevision, $old)->text === $candidate->text,
	'A membership-only edit must be reviewable and replayable without the saved alias catalog.');

$limit = [];
for ($i = 1; $i <= AddressAliases::MAX_RESOLVED_MEMBERS; $i++) {
	$limit[] = '2001:db8:9::' . dechex($i);
}
sort($limit, SORT_STRING);
$one = ['lan' => 'em0', 'nat' => null, 'rules' => [['action'=>'pass','source'=>'@Office','destination'=>'any','family'=>'inet6']],
	'tables' => ['Office' => $limit]];
checkAliasCandidate(SavedCandidate::fromInput($candidate->ruleRevision, $candidate->natRevision, $one)->tables[$office] === $limit,
	'The maximum resolved table must replay in full.');
foreach ([[], null, ['Office' => ['192.0.2.12']], $old['tables'] + ['Unused' => ['192.0.2.4']],
	array_replace($old['tables'], ['Office' => $limit]),
	array_replace($old['tables'], ['Office' => ['@Staff']]), array_replace($old['tables'], ['Office' => ['192.0.2.1/32']]),
	array_replace($old['tables'], ['Office' => ['192.0.2.4','192.0.2.4']]), array_replace($old['tables'], ['Office' => ['192.0.2.4','192.0.2.1']]),
	array_replace($old['tables'], ['Office' => ['2001:db8::1/64']])] as $bad) {
	try {
		SavedCandidate::fromInput($candidate->ruleRevision, $candidate->natRevision, array_replace($old, ['tables' => $bad]));
	} catch (InvalidArgumentException) {
		continue;
	}
	throw new RuntimeException('A confirmed generation accepted an inconsistent or unbounded table input.');
}
$literal = ['action'=>'pass','source'=>'192.0.2.1','destination'=>'any'];
$legacy = ['lan'=>'em0','rules'=>[$literal],'nat'=>null];
$digest = str_repeat('a', 64);
$restored = SavedCandidate::fromInput($digest, $digest, $legacy);
checkAliasCandidate($restored->input() === $legacy && $restored->tables === []
	&& $restored->text === "block drop all\npass quick on lo0 all\npass in quick on em0 inet from 192.0.2.1 to any tag FS_LAN_PASS keep state (floating)\n"
	. "pass out quick inet all tagged FS_LAN_PASS keep state (floating)\n", 'A pre-alias generation must reproduce its original PF bytes.');
echo "Verified closed address tables, alias-only edits, dual-family operands and immutable replay.\n";
