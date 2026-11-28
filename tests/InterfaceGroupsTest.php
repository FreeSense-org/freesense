<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Network\Interfaces\InterfaceGroups;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
$doc = new DOMDocument();
$doc->loadXML('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><descr>Office</descr></lan>'
	. '<opt1><enable/><if>em1</if></opt1><opt2><enable/><if>ipsec1</if></opt2><wan><if>em2</if></wan></interfaces>'
	. '<aliases><alias><name>Printers</name><member>192.0.2.5</member></alias></aliases><firewall/></freesense>');
$initial = InterfaceGroups::snapshot($doc);
if ($initial['availableRoles'] !== ['lan' => 'em0', 'opt1' => 'em1']) {
	throw new RuntimeException('Interface group choices included a VTI or disabled assignment.');
}
foreach (['office', 'PRINTERS', 'em2', 'pkg_members', 'l0', '2floor', 'members-and', 'sixteencharacters', 'pass'] as $name) {
	try {
		InterfaceGroups::save($doc, $initial['revision'], null, $name, '', []);
	} catch (InvalidField $e) {
		if ($e->field === 'name') {
			continue;
		}
		throw $e;
	}
	throw new RuntimeException('Reserved group name accepted.');
}
$state = InterfaceGroups::save($doc, $initial['revision'], null, 'Lab', 'A & B', ['opt1', 'lan']);
$id = $state['groups'][0]['id'];
$state = InterfaceGroups::save($doc, $state['revision'], $id, 'Floor_A', 'Renamed', []);
if ($state['groups'] !== [['id' => $id, 'name' => 'Floor_A', 'description' => 'Renamed', 'members' => []]]) {
	throw new RuntimeException('Renaming or emptying the group changed its identity.');
}
$rule = $doc->getElementsByTagName('firewall')->item(0)->appendChild($doc->createElement('rule'));
$rule->setAttribute('interface', "group:$id");
try {
	InterfaceGroups::remove($doc, $state['revision'], $id);
	throw new RuntimeException('A referenced group was removed.');
} catch (DomainException) {}
$rule->remove();
$doc->getElementsByTagName('opt1')->item(0)->getElementsByTagName('if')->item(0)->textContent = 'em4';
try {
	InterfaceGroups::save($doc, $state['revision'], $id, 'Floor_B', '', ['lan']);
	throw new RuntimeException('Reassignment failed to invalidate a stale editor.');
} catch (DomainException) {}
$state = InterfaceGroups::snapshot($doc);
$state = InterfaceGroups::remove($doc, $state['revision'], $id);
if ($state['groups']) {
	throw new RuntimeException('Unused interface group survived deletion.');
}
echo "Group membership, namespace collisions, stable identities, referenced deletion and stale revisions passed.\n";
