<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Firewall\Aliases\AliasCatalog;
use FreeSense\Firewall\Aliases\AliasTables;
use FreeSense\Firewall\Nat\PortForward;
use FreeSense\Firewall\Nat\PortForwards;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
function insist(bool $condition, string $why): void {
	if (!$condition) {
		throw new RuntimeException($why);
	}
}
function invalid(Closure $call, ?string $field = null): void {
	try {
		$call();
	} catch (InvalidArgumentException $error) {
		insist($field === null || ($error instanceof InvalidField && $error->field === $field), "Wrong validation for $field.");
		return;
	}
	throw new RuntimeException('Expected the invalid alias mapping to fail.');
}
$doc = ConfigurationDocument::parse('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
	. '<wan><enable/><if>em1</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet></wan></interfaces></freesense>');
$addresses = AliasCatalog::Addresses;
$ports = AliasCatalog::Ports;
$set = static fn(AliasCatalog $kind, string $name, array $members): array =>
	$kind->put($doc, $kind->draft($doc)['revision'], $name, $members);
$save = static fn(array $rows): array => PortForwards::replace($doc, PortForwards::draft($doc)['revision'], $rows);
$set($addresses, 'PeersLeaf', ['203.0.113.0/28', '2001:db8::2']);
$set($addresses, 'RemotePeers', ['@PeersLeaf']);
$set($ports, 'FirstPublic', ['21510:21511', '21512:21513']);
$set($ports, 'AllPublic', ['@FirstPublic', '21520']);
$set($ports, 'PeerPorts', ['45010:45012', '45020:45023']);
$row = ['id' => str_repeat('1', 32), 'enabled' => true, 'protocol' => 'tcp/udp', 'source' => '@RemotePeers',
	'source_port_alias' => 'PeerPorts', 'public_port_alias' => 'AllPublic', 'target' => '192.0.2.2', 'target_port' => 31510];
$other = ['id' => str_repeat('2', 32), 'enabled' => false, 'protocol' => 'udp', 'source' => '203.0.113.34',
	'source_port' => 45010, 'public_port' => 21510, 'target' => '192.0.2.3', 'target_port' => 80];
$listed = $save([$row, $other]);
insist($listed['forwards'][0]['source'] === '@RemotePeers', 'The selected source alias was lost.');
try {
	PortForward::fromFields($row)->sourceSelector();
	throw new RuntimeException('An unresolved alias selector produced a partial operand.');
} catch (LogicException) {}
foreach ([['source_port' => 45010], ['public_port_end' => 21513], ['public_port' => 21510]] as $ambiguous) {
	invalid(fn() => $save([$row + $ambiguous]));
}
invalid(fn() => $save([array_replace($row, ['source' => '@Missing'])]), 'source');
invalid(fn() => $save([array_replace($row, ['source_port_alias' => 'RemotePeers'])]), 'source_port_alias');
invalid(fn() => $save([array_replace($row, ['public_port_alias' => 'Unknown'])]), 'public_port_alias');
invalid(fn() => $save([$row, array_replace($other, ['source' => '203.0.113.2'])]), 'public_port');
$before = $doc->saveXML();
invalid(fn() => $set($addresses, 'PeersLeaf', ['203.0.113.2','peer.example']), 'public_port');
invalid(fn() => $set($addresses, 'PeersLeaf', ['203.0.113.34']), 'public_port');
invalid(fn() => $set($addresses, 'PeersLeaf', ['2001:db8::2']), 'source');
invalid(fn() => $ports->remove($doc, $ports->draft($doc)['revision'], 'PeerPorts'), 'source_port_alias');
insist($before === $doc->saveXML(), 'A rejected alias change altered configuration.');
// Ordinary rules and forwards refer to one immutable native address table.
$entry = $doc->documentElement->appendChild($doc->createElement('firewall'))->appendChild($doc->createElement('rule'));
foreach (['id' => str_repeat('c', 32), 'enabled' => 'true', 'action' => 'block', 'source' => '@RemotePeers', 'destination' => 'any'] as $key => $value) {
	$entry->setAttribute($key, $value);
}
$first = SavedCandidate::fromDocument($doc);
$name = AliasTables::nativeName('RemotePeers');
insist(count($first->tables) === 1 && substr_count($first->text, "table <$name> const") === 1
	&& str_contains($first->text, "inet proto udp from <$name> port 45010:45012 to 198.51.100.1 port 21510:21513")
	&& str_contains($first->text, '-> 192.0.2.2 port 31510'), 'Lost the cross-catalog NAT selectors or fixed redirect.');
$set($ports, 'FirstPublic', ['21521:21522']);
$next = SavedCandidate::fromDocument($doc);
insist($first->text !== $next->text && PortForwards::draft($doc)['revision'] !== $listed['revision'], 'Nested edit did not invalidate the mapping review.');
insist(SavedCandidate::fromInput($first->ruleRevision, $first->natRevision, $first->input())->text === $first->text,
	'Frozen rules changed after a draft edit.');
$bad = $first->input();
$bad['forwards']['aliases']['addresses']['RemotePeers'] = ['203.0.113.222'];
invalid(fn() => SavedCandidate::fromInput($first->ruleRevision, $first->natRevision, $bad));
unset($row['target_port']);
$save([$row, $other]);
insist(str_contains(SavedCandidate::fromDocument($doc)->text, '-> 192.0.2.2 port 21520:21522'), 'Keeping original ports lost the public range.');
echo "Nested forward aliases, numeric and preserved translations, disjoint reservations, edit conflicts and shared-table replay passed.\n";
