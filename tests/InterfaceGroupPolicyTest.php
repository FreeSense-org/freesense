<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Aliases\AliasTables;
use FreeSense\Firewall\GroupLinks;
use FreeSense\Firewall\Activation\PolicyPreview;
use FreeSense\Network\Interfaces\InterfaceGroups;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
$doc = new DOMDocument();
$doc->loadXML('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
	. '<wan><enable/><if>em1</if><ipaddr>dhcp</ipaddr><upstream4>dhcp</upstream4></wan>'
	. '<opt1><enable/><if>em2</if></opt1></interfaces><firewall/></freesense>');
$before = InterfaceGroups::snapshot($doc);
$draft = InterfaceGroups::save($doc, $before['revision'], null, 'Offices', '', ['wan', 'opt1']);
$id = $draft['groups'][0]['id'];
$filter = $doc->getElementsByTagName('firewall')->item(0);
foreach ([['block', 'opt1'], ['pass', "group:$id"]] as $i => [$action, $interface]) {
	$rule = $filter->appendChild($doc->createElement('rule'));
	foreach (['action' => $action, 'interface' => $interface, 'id' => str_repeat((string)($i+1), 32),
		'enabled' => 'true', 'source' => 'any', 'destination' => '192.0.2.10', 'protocol' => 'tcp', 'destination_port' => '443'] as $key => $value) {
		$rule->setAttribute($key, $value);
	}
}
$candidate = SavedCandidate::fromDocument($doc, observe: static fn() => throw new RuntimeException('Unexpected DHCP observation for a group.'));
$group = strpos($candidate->text, 'pass in quick on em1');
$ordinary = strpos($candidate->text, 'block drop in quick on em2');
if ($group === false || !str_contains($candidate->text, 'pass in quick on em2') || $ordinary === false || $group > $ordinary || str_contains($candidate->text, 'reply-to')
	|| $candidate->leaseTuple !== null || $candidate->groups->input !== ["group:$id" => ['wan' => 'em1', 'opt1' => 'em2']]) {
	throw new RuntimeException('Group membership, priority or ordinary return routing changed.');
}
$input = $candidate->input();
$recover = static fn(array $input) => SavedCandidate::fromInput($candidate->ruleRevision, $candidate->natRevision, $input);
if ($recover($input)->text !== $candidate->text) {
	throw new RuntimeException('Group journal input failed to reconstruct the approved rules.');
}
foreach ([[], ["group:$id" => ['lan' => 'em2']], ["group:$id" => ['wan' => 'em1', 'opt1' => 'em1']]] as $bad) {
	try {
		$recover(['groups' => $bad] + $input);
		throw new RuntimeException('Invalid group input crossed the journal boundary.');
	} catch (InvalidArgumentException) {}
}
$draft = InterfaceGroups::save($doc, $draft['revision'], $id, 'Offices', '', []);
try {
	$candidate->requireAssignments($doc);
	throw new RuntimeException('A changed group could replay an old permission.');
} catch (DomainException) {}
$empty = SavedCandidate::fromDocument($doc);
if (str_contains($empty->text, 'FS_G_') || str_contains($empty->text, 'pass in quick')) {
	throw new RuntimeException('An empty group granted a firewall pass.');
}
$members = [];
for ($i = 1; $i <= 128; ++$i) {
	$members['opt' . $i] = 'em' . $i;
}
$wide = array_fill(0, 4, ['action' => 'pass', 'interface' => "group:$id", 'family' => 'inet6',
	'protocol' => 'icmp', 'source' => 'any', 'destination' => 'any', 'icmp_types' => range(0, 255)]);
$bindings = GroupLinks::fromInput(["group:$id" => $members], $wide);
try {
	(new PolicyPreview())->renderRules(PolicyPreview::parseRules($wide), 'em0', new AliasTables([], $wide), groups: $bindings);
	throw new RuntimeException('Oversized group rule expansion bypassed the native policy length limit.');
} catch (InvalidArgumentException $e) {
	if (!str_contains($e->getMessage(), 'policy size limit')) {
		throw $e;
	}
}
echo "Group rule precedence, DHCP independence, empty membership and journal reconstruction passed.\n";
