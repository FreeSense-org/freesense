<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Firewall\Aliases\AliasCatalog;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\PolicyRule;
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

$doc = new DOMDocument();
$doc->loadXML('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces><firewall/></freesense>');
$catalog = AliasCatalog::Ports;
$draft = $catalog->draft($doc);
$draft = $catalog->put($doc, $draft['revision'], 'ServiceBase', ['80', '443:445', '446']);
$draft = $catalog->put($doc, $draft['revision'], 'NestedServices', ['@ServiceBase', '443', '65535']);
$filter = $doc->getElementsByTagName('firewall')->item(0);
$rule = $filter->appendChild($doc->createElement('rule'));
foreach (['id' => str_repeat('a', 32), 'enabled' => 'true', 'action' => 'pass', 'source' => 'any', 'destination' => 'any',
	'protocol' => 'tcp/udp', 'source_port_alias' => 'NestedServices', 'destination_port_alias' => 'NestedServices'] as $key => $value) {
	$rule->setAttribute($key, $value);
}
$candidate = SavedCandidate::fromDocument($doc);
$input = $candidate->input();
foreach (['tcp', 'udp'] as $proto) {
	if ($input['port_sets']['NestedServices'][$proto] !== [[80,80], [443,446], [65535,65535]]) {
		throw new RuntimeException('Port membership union changed.');
	}
	if (substr_count($candidate->text, "on em0 inet proto $proto ") !== 9
		|| !str_contains($candidate->text, "proto $proto from any port 443:446 to any port 65535")) {
		throw new RuntimeException('Missing ordered pairs of source and destination ranges.');
	}
}
$recover = fn($in) => SavedCandidate::fromInput($candidate->ruleRevision, $candidate->natRevision, $in);
if ($recover($input)->text !== $candidate->text) throw new RuntimeException('Nonidentical replay.');
$draft = $catalog->put($doc, $draft['revision'], 'ServiceBase', ['8080']);
if (SavedCandidate::fromDocument($doc)->text === $candidate->text || $recover($input)->text !== $candidate->text) {
	throw new RuntimeException('Frozen alias journal followed edited aliases.');
}
$rule->setAttribute('enabled', 'false');
foreach ([
	fn() => $catalog->remove($doc, $draft['revision'], 'NestedServices'),
	fn() => $catalog->remove($doc, $draft['revision'], 'ServiceBase'),
	fn() => $catalog->put($doc, $draft['revision'], 'ServiceBase', ['@NestedServices']),
	fn() => AliasCatalog::Addresses->put($doc, AliasCatalog::Addresses->draft($doc)['revision'], 'servicebase', ['192.0.2.1']),
	fn() => $recover(['port_sets' => ['NestedServices' => ['tcp'=>[[1,1],[2,3]], 'udp'=>[[1,1]]]]] + $input),
	fn() => PolicyRule::fromRecord(['action'=>'pass','protocol'=>'udp','source'=>'any','destination'=>'any','source_port'=>80,'source_port_alias'=>'ServiceBase'],1),
] as $refuse) {
	try {
		$refuse();
		throw new RuntimeException('Inconsistent alias input accepted.');
	} catch (InvalidArgumentException) {}
}
echo "Nested port aliases on both endpoints, interval adjacency, disabled references, typed namespace, edit and replay passed.\n";
