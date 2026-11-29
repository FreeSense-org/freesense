<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Firewall\Nat\OneToOneMappings;
use FreeSense\Firewall\Activation\SavedCandidate;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/fixtures/HostDefaultLines.php';
function one(bool $yes, string $why): void { if (!$yes) throw new RuntimeException($why); }
function invalid(callable $action): void {
	try { $action(); } catch (InvalidArgumentException | DomainException) {return;}
	throw new RuntimeException('Invalid mapping unexpectedly accepted.');
}
$doc = ConfigurationDocument::parse('<freesense format="2.0"><interfaces><wan><if>em0</if><enable/><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet></wan>'
	. '<lan><if>em1</if><enable/><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces></freesense>');
$old = SavedCandidate::fromDocument($doc);
$save = static fn(array $rows): array => OneToOneMappings::replace($doc, OneToOneMappings::draft($doc)['revision'], $rows);
$one = ['id'=>str_repeat('a',32),'enabled'=>true,'external'=>'203.0.113.8','internal'=>'192.0.2.8/29','destination'=>'198.51.100.2','description'=>'Routed & scoped'];
$two = ['id'=>str_repeat('b',32),'enabled'=>true,'external'=>'198.51.100.1','internal'=>'192.0.2.2','destination'=>'any'];
$saved = $save([$one,$two]);
$policy = SavedCandidate::fromDocument($doc);
one(
	withoutHostDefaults(
	$policy
	->text) === "binat on em0 inet from 192.0.2.8/29 to 198.51.100.2 -> 203.0.113.8/29 # LAN em1 192.0.2.1/24 WAN em0 198.51.100.1/24\nbinat on em0 inet from 192.0.2.2 to any -> 198.51.100.1\nblock drop all\npass quick on lo0 all\n",
	'1:1 mappings added a permission, reordered rows or lost a prefix.');
one($policy->text === SavedCandidate::fromInput($policy->ruleRevision,$policy->natRevision,$policy->input())->text, 'Immutable replay differs.');
$lan = $doc->getElementsByTagName('lan')->item(0)->getElementsByTagName('if')->item(0);
$lan->textContent = 'em9';
one($policy->text !== SavedCandidate::fromDocument($doc)->text, 'Reassigning LAN retained a stale review digest.');
$lan->textContent = 'em1';
foreach ([['external'=>'203.0.113.9'], ['external'=>'192.0.2.8'], ['internal'=>'192.0.2.0/29'], ['internal'=>'192.0.2.255'],
	['external'=>'224.0.0.0'], ['external'=>'198.51.100.0','internal'=>'192.0.2.2'], ['destination'=>'::1'], ['destination'=>'self'], ['internal'=>'192.0.2.1/32']] as $invalid) {
	invalid(fn()=>$save([array_replace($one,$invalid)]));
}
one(OneToOneMappings::draft($doc) === $saved, 'Rejected draft changed saved rows.');
$save([array_replace($one,['enabled'=>false])]);
one(SavedCandidate::fromDocument($doc)->input() === $old->input(), 'Disabled rows changed historical journal input.');
$doc->getElementsByTagName('wan')->item(0)->getElementsByTagName('if')->item(0)->textContent = 'em9';
invalid(fn()=>$policy->requireAssignments($doc));
invalid(fn()=>OneToOneMappings::replace($doc,$saved['revision'],[]));
echo "Static bidirectional NAT bindings, equal ranges, scopes, replay, permissions and declaration order verified.\n";
