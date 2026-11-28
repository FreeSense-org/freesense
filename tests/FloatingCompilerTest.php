<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Network\Interfaces\InterfaceGroups;
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

$doc = new DOMDocument();
$doc->loadXML('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
	. '<wan><enable/><if>em1</if><ipaddr>dhcp</ipaddr><upstream4>dhcp</upstream4></wan>'
	. '<opt1><enable/><if>em2</if></opt1></interfaces><firewall/></freesense>');
$group = InterfaceGroups::save($doc, InterfaceGroups::snapshot($doc)['revision'], null, 'Offices', '', ['wan', 'opt1']);
$id = $group['groups'][0]['id'];
$rows = [
	['action' => 'pass'],
	['action' => 'reject', 'traffic' => 'floating', 'interfaces' => "group:$id,wan", 'direction' => 'out', 'quick' => 'true'],
	['action' => 'pass', 'traffic' => 'floating', 'interfaces' => 'wan', 'direction' => 'in', 'quick' => 'false'],
	['action' => 'match', 'traffic' => 'floating', 'direction' => 'any', 'log' => 'true', 'family' => 'inet6'],
];
foreach ($rows as $i => $row) {
	$node = $doc->getElementsByTagName('firewall')->item(0)->appendChild($doc->createElement('rule'));
	foreach ($row + ['id'=>str_repeat((string)($i + 1), 32), 'enabled'=>'true', 'source'=>'any', 'destination'=>'any'] as $key => $value) {
		$node->setAttribute($key, $value);
	}
}
$candidate = SavedCandidate::fromDocument($doc);
$expect = ['pass out inet all tagged FS_LAN_PASS', 'block return out quick on em1',
	'block return out quick on em2', 'pass in on em1', 'match log inet6', 'pass in quick on em0'];
$previous = -1;
foreach ($expect as $prefix) {
	$offset = strpos($candidate->text, $prefix);
	if ($offset === false || $offset <= $previous || substr_count($candidate->text, $prefix) !== 1) {
		throw new RuntimeException("Wrong floating scope or priority for $prefix.");
	}
	$previous = $offset;
}
$input = $candidate->input();
$replay = static fn(array $journal) => SavedCandidate::fromInput($candidate->ruleRevision, $candidate->natRevision, $journal);
if ($candidate->leaseTuple !== null || $replay($input)->text !== $candidate->text) {
	throw new RuntimeException('Unexpected forced return path or non-reproducible journal.');
}
try {
	$replay(['ingress' => ['wan' => ['device' => 'em2']]] + $input);
	throw new RuntimeException('Ambiguous floating device survived replay.');
} catch (InvalidArgumentException) {}
$doc->getElementsByTagName('if')->item(1)->nodeValue = 'em8';
try {
	$candidate->requireAssignments($doc);
	throw new RuntimeException('Reassigned WAN survived replay.');
} catch (DomainException) {}
echo "Floating compiler reproduced ordered device selections, mixed-family rules and refusal after rebinding.\n";
