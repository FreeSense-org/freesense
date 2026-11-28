<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Validation\InvalidField;
use FreeSense\Vpn\Ipsec\AdvancedSettingsEditor;
use FreeSense\Vpn\Ipsec\IpsecSection;
use FreeSense\Vpn\Ipsec\MobileClientsEditor;
use FreeSense\Vpn\Ipsec\Phase1Editor;
use FreeSense\Vpn\Ipsec\Phase2Editor;
use FreeSense\Vpn\Ipsec\PreSharedKeys;
use FreeSense\Vpn\Ipsec\TunnelCatalog;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/FakeIpsecHost.php';

function editorCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

function editorRefuses(callable $call, string $field, string $message): void {
	try {
		$call();
	} catch (InvalidField $error) {
		editorCheck($error->field === $field, $message . ' (reported ' . $error->field . ': ' . $error->getMessage() . ')');
		return;
	}
	throw new RuntimeException($message . ' (accepted)');
}

function editorDoc(): DOMDocument {
	$doc = new DOMDocument();
	$doc->preserveWhiteSpace = false;
	$doc->load(__DIR__ . '/fixtures/ipsec/config-1.2-ipsec.xml');
	return $doc;
}

function outside(DOMDocument $doc): string {
	$copy = clone $doc;
	foreach (iterator_to_array($copy->getElementsByTagName('ipsec')) as $node) {
		$node->parentNode->removeChild($node);
	}
	return $copy->saveXML();
}

$host = new FakeIpsecHost();
$interfaces = ['wan' => 'WAN', 'lan' => 'LAN'];
$p1Values = static fn(array $over = []): array => $over + [
	'descr' => 'Site A', 'disabled' => false, 'iketype' => 'ikev2', 'mode' => 'main', 'protocol' => 'inet', 'interface' => 'wan',
	'remotegw' => '198.51.100.2', 'authentication_method' => 'pre_shared_key', 'pskey' => '', 'myid_type' => 'myaddress', 'myid_data' => '',
	'peerid_type' => 'peeraddress', 'peerid_data' => '', 'encryption' => [
		['algorithm' => 'aes', 'keylen' => '256', 'hash' => 'sha256', 'prf' => 'sha256', 'dhgroup' => '14'],
		['algorithm' => 'aes128gcm', 'keylen' => '128', 'hash' => 'sha384', 'prf' => 'sha384', 'dhgroup' => '31']],
	'prfselect_enable' => false, 'lifetime' => '28800', 'rekey_time' => '', 'reauth_time' => '', 'rand_time' => '', 'startaction' => '', 'closeaction' => '',
	'dpd_enable' => true, 'dpd_delay' => '10', 'dpd_maxfail' => '5', 'nat_traversal' => 'on', 'mobike' => 'off', 'ikeport' => '', 'nattport' => '',
	'gw_duplicates' => false, 'splitconn' => false, 'tfc_enable' => false, 'tfc_bytes' => '',
];

/* Re-saving phase 1 #1 with its own values keeps the stored PSK (empty field) and every other section byte for byte. */
$doc = editorDoc();
$before = outside($doc);
$editor = new Phase1Editor($interfaces);
editorCheck($editor->save($doc, '1', $p1Values()) === '1', 'Phase 1 save did not return its ikeid.');
$p1 = (new IpsecSection($doc))->phase1ById('1');
editorCheck(IpsecSection::str($p1, 'pre-shared-key') === 'site-a-psk-0123456789' && IpsecSection::str($p1, 'dpd_delay') === '10', 'An empty PSK did not keep the stored key.');
editorCheck(outside($doc) === $before, 'A phase 1 save changed sections outside ipsec.');
editorCheck(!isset($p1['mode']) && IpsecSection::str($p1['encryption']['item'][1]['encryption-algorithm'], 'name') === 'aes128gcm',
	'IKEv2 kept a negotiation mode or lost a proposal.');

/* New entry: next ikeid, appended after the last phase 1. */
$id = $editor->save($doc, null, $p1Values(['descr' => 'New', 'remotegw' => '198.51.100.99', 'pskey' => 'new-psk']));
editorCheck($id === '6', 'The new phase 1 did not get the next free ikeid.');
$names = array_map(static fn(DOMNode $n): string => $n->nodeName, iterator_to_array($doc->getElementsByTagName('ipsec')->item(0)->childNodes));
editorCheck(array_search('phase1', array_reverse($names, true), true) < array_search('phase2', $names, true), 'The new phase 1 was not placed with the others.');

/* Pinned refusals reported at their field. */
editorRefuses(fn() => $editor->save(editorDoc(), null, $p1Values(['remotegw' => '198.51.100.2', 'pskey' => 'x'])), 'remotegw', 'A duplicate remote gateway was accepted.');
editorRefuses(fn() => $editor->save(editorDoc(), null, $p1Values(['remotegw' => '198.51.100.98'])), 'pskey', 'A PSK tunnel without a key was accepted.');
editorRefuses(fn() => $editor->save(editorDoc(), null, $p1Values(['remotegw' => '2001:db8::9', 'pskey' => 'x'])), 'remotegw', 'An IPv6 gateway with IPv4 protocol was accepted.');
editorRefuses(fn() => $editor->save(editorDoc(), null, $p1Values(['remotegw' => '198.51.100.98', 'pskey' => 'x', 'iketype' => 'ikev1'])),
	'encryption', 'AES-GCM with IKEv1 was accepted.');
editorRefuses(fn() => $editor->save(editorDoc(), null, $p1Values(
	['remotegw' => '198.51.100.98', 'pskey' => 'x', 'lifetime' => '100', 'rekey_time' => '200'])), 'lifetime',
	'A life time below the rekey time was accepted.');
editorRefuses(fn() => $editor->save(editorDoc(), null, $p1Values(['remotegw' => '0.0.0.0', 'pskey' => 'x'])), 'startaction', '0.0.0.0 with a start action was accepted.');
editorRefuses(fn() => $editor->save(editorDoc(), null, $p1Values(
	['remotegw' => '198.51.100.98', 'pskey' => 'x', 'myid_type' => 'fqdn', 'myid_data' => ''])), 'myid_data',
	'An empty FQDN identifier was accepted.');
editorRefuses(fn() => $editor->save(editorDoc(), null, $p1Values(['remotegw' => '198.51.100.98', 'pskey' => 'x', 'interface' => 'opt9'])),
	'interface', 'An unknown interface was accepted.');
editorRefuses(fn() => $editor->save(editorDoc(), null, $p1Values(
	['remotegw' => '198.51.100.98', 'authentication_method' => 'cert', 'caref' => 'missing', 'certref' => 'x'])), 'certref',
	'A missing certificate was accepted.');
editorRefuses(fn() => $editor->save(editorDoc(), null, $p1Values(['mobile' => true, 'authentication_method' => 'eap-radius'])), 'mobile', 'A second mobile phase 1 was accepted.');

/* Phase 2: edit keeps reqid/uniqid; new gets the next reqid; refusals. */
$p2 = new Phase2Editor($interfaces, $host);
$p2Values = static fn(array $over = []): array => $over + ['descr' => 'LAN to A', 'disabled' => false, 'mode' => 'tunnel', 'localid_type' => 'lan',
	'localid_address' => '', 'localid_netbits' => '', 'natlocalid_type' => 'none', 'natlocalid_address' => '', 'natlocalid_netbits' => '',
	'remoteid_type' => 'network', 'remoteid_address' => '10.20.0.0', 'remoteid_netbits' => '16', 'proto' => 'esp',
	'ealgos' => [['algorithm' => 'aes', 'keylen' => 'auto'], ['algorithm' => 'aes128gcm', 'keylen' => '128']], 'halgos' => ['hmac_sha256', 'hmac_sha512'],
	'pfsgroup' => '14', 'lifetime' => '3600', 'rekey_time' => '', 'rand_time' => '', 'pinghost' => '10.20.0.1', 'keepalive' => false];
$doc = editorDoc();
$fixtureP2 = $doc->saveXML(TunnelCatalog::phase2Element($doc, '5f1a00000001'));
editorCheck($p2->save($doc, '5f1a00000001', $p2Values()) === '5f1a00000001', 'Phase 2 edit changed the uniqid.');
editorCheck($doc->saveXML(TunnelCatalog::phase2Element($doc, '5f1a00000001')) === $fixtureP2, 'Re-saving a 1.2 phase 2 changed its stored shape.');
$new = $p2->save($doc, null, $p2Values(['ikeid' => '1', 'remoteid_address' => '10.22.0.0', 'descr' => 'third']));
$saved = IpsecSection::element(TunnelCatalog::phase2Element($doc, $new));
editorCheck(IpsecSection::str($saved, 'reqid') === '8' && strlen($new) === 13, 'A new phase 2 did not get the next reqid or a uniqid.');
editorRefuses(fn() => $p2->save(editorDoc(), null, $p2Values(['ikeid' => '1'])), 'remoteid_address', 'A duplicate local/remote pair was accepted.');
editorRefuses(fn() => $p2->save(editorDoc(), null, $p2Values(
	['ikeid' => '1', 'remoteid_address' => '10.23.0.0', 'halgos' => [], 'ealgos' => [['algorithm' => 'aes', 'keylen' => '128']]])), 'halgos',
	'AES without a hash was accepted.');
editorRefuses(fn() => $p2->save(editorDoc(), null, $p2Values(['ikeid' => '1', 'remoteid_address' => '2001:db8:1::', 'remoteid_netbits' => '48'])),
	'remoteid_address', 'An IPv6 remote network in IPv4 tunnel mode was accepted.');
editorRefuses(fn() => $p2->save(editorDoc(), null, $p2Values(['ikeid' => '3', 'mode' => 'vti', 'localid_type' => 'lan'])), 'localid_type',
	'VTI with an interface macro was accepted.');
editorRefuses(fn() => $p2->save(editorDoc(), null, $p2Values(['ikeid' => '99'])), 'ikeid', 'A phase 2 of a missing phase 1 was accepted.');

/* VTI assigned: delete/disable refused. */
$doc = editorDoc();
$wan = $doc->createElement('interfaces');
$opt = $wan->appendChild($doc->createElement('opt2'));
$opt->appendChild($doc->createElement('if', 'ipsec5'));
$doc->documentElement->appendChild($wan);
editorRefuses(fn() => TunnelCatalog::deletePhase2($doc, '5f1a00000005'), 'uniqid', 'An assigned VTI phase 2 was deleted.');
editorRefuses(fn() => TunnelCatalog::deletePhase1($doc, '3'), 'ikeid', 'A phase 1 with an assigned VTI was deleted.');
editorRefuses(fn() => TunnelCatalog::togglePhase1($doc, '3'), 'ikeid', 'A phase 1 with an assigned VTI was disabled.');
TunnelCatalog::deletePhase1($doc, '2');
editorCheck((new IpsecSection($doc))->phase1ById('2') === null && (new IpsecSection($doc))->phase2Of('2') === [], 'Deleting a phase 1 left it or its phase 2 entries.');
TunnelCatalog::togglePhase1($doc, '1');
editorCheck(IpsecSection::flag((new IpsecSection($doc))->phase1ById('1'), 'disabled'), 'Toggle did not disable.');
TunnelCatalog::togglePhase1($doc, '1');
editorCheck(!IpsecSection::flag((new IpsecSection($doc))->phase1ById('1'), 'disabled'), 'Toggle did not enable.');
TunnelCatalog::movePhase1($doc, '3', 'up');
editorCheck(array_map(static fn(array $p): string => IpsecSection::str($p, 'ikeid'), (new IpsecSection($doc))->phase1()) === ['3', '1', '4', '5'], 'Move up did not reorder.');
$snap = TunnelCatalog::snapshot($doc, $host);
editorCheck(!str_contains(json_encode($snap), 'psk') && count($snap['rows']) === 4 && $snap['rows'][0]['phase2'][0]['vtiAssigned'] === true,
	'Snapshot leaked a key or missed VTI state.');
try {
	TunnelCatalog::requireRevision($doc, str_repeat('0', 64));
	throw new RuntimeException('A stale revision was accepted.');
} catch (DomainException) {}
TunnelCatalog::requireRevision($doc, TunnelCatalog::revision($doc));

/* Mobile clients round trip: values() -> save() leaves ipsec/client unchanged. */
$doc = editorDoc();
$clientBefore = (new IpsecSection($doc))->client();
unset($clientBefore['group_source']); // 1.2 removed group_source=disabled on save as well
ksort($clientBefore);
MobileClientsEditor::save($doc, MobileClientsEditor::values($doc));
$clientAfter = (new IpsecSection($doc))->client();
ksort($clientAfter);
editorCheck($clientAfter === $clientBefore, 'Mobile client round trip changed the stored settings.');
editorRefuses(fn() => MobileClientsEditor::save(editorDoc(), ['user_source' => ['Local Database']] + MobileClientsEditor::values(editorDoc())),
	'user_source', 'A non-RADIUS source with EAP-RADIUS was accepted.');
editorRefuses(fn() => MobileClientsEditor::save(editorDoc(), ['login_banner' => 'a{b'] + MobileClientsEditor::values(editorDoc())), 'login_banner',
	'A banner with a brace was accepted.');

/* Pre-shared keys */
$doc = editorDoc();
PreSharedKeys::save($doc, null, ['ident' => 'carol@example.test', 'type' => 'PSK', 'psk' => 'carol-psk', 'ident_type' => 'email',
	'pool_address' => '', 'pool_netbits' => '', 'dns_address' => '']);
editorCheck(count(PreSharedKeys::snapshot($doc)['rows']) === 3 && !str_contains(json_encode(PreSharedKeys::snapshot($doc)), 'carol-psk'),
	'Key add failed or the list leaked a key.');
PreSharedKeys::save($doc, '0', ['ident' => 'roadwarrior@example.test', 'type' => 'EAP', 'psk' => '', 'ident_type' => 'email',
	'pool_address' => '10.7.201.0', 'pool_netbits' => '28', 'dns_address' => '192.0.2.12']);
editorCheck(str_contains($doc->saveXML(), '<pre-shared-key>eap-secret-1</pre-shared-key>'), 'An empty key field did not keep the stored key.');
editorRefuses(fn() => PreSharedKeys::save(editorDoc(), null, ['ident' => 'alice', 'type' => 'PSK', 'psk' => 'x']), 'ident', 'A user name as identifier was accepted.');
editorRefuses(fn() => PreSharedKeys::save(editorDoc(), null, ['ident' => 'allusers', 'type' => 'PSK', 'psk' => 'x']), 'ident', 'A duplicate identifier was accepted.');
editorRefuses(fn() => PreSharedKeys::save(editorDoc(), null, ['ident' => 'a b', 'type' => 'PSK', 'psk' => 'x']), 'ident', 'An identifier with a space was accepted.');
PreSharedKeys::delete($doc, '1');
editorCheck(count(PreSharedKeys::snapshot($doc)['rows']) === 2, 'Key delete failed.');

/* Advanced settings round trip and restart detection */
$doc = editorDoc();
$values = AdvancedSettingsEditor::values($doc);
editorCheck($values['autoexcludelanaddress'] === true && $values['logging']['ike'] === '3' && $values['uniqueids'] === 'keep', 'Advanced values misread the stored settings.');
editorCheck(AdvancedSettingsEditor::save($doc, $values) === false, 'An unchanged advanced save asked for a restart.');
$reread = AdvancedSettingsEditor::values($doc);
editorCheck($reread == $values, 'Advanced settings did not survive a round trip.');
editorCheck(AdvancedSettingsEditor::save($doc, ['unityplugin' => false] + $values) === true, 'Turning off Cisco Unity did not ask for a restart.');
editorRefuses(fn() => AdvancedSettingsEditor::save(editorDoc(), ['port' => '4500', 'port_nat_t' => '4500'] + $values), 'port_nat_t', 'Equal IKE and NAT-T ports were accepted.');
editorRefuses(fn() => AdvancedSettingsEditor::save(editorDoc(),
	['bypassrules' => [['source' => '10.0.0.0', 'srcmask' => '8', 'destination' => '2001:db8::', 'dstmask' => '32']]] + $values), 'bypassrules',
	'A mixed-family bypass rule was accepted.');

echo "Phase 1/2 editors, list actions with VTI refusals, mobile clients, pre-shared keys and advanced settings passed.\n";
