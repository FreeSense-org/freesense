<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Automatic\IpsecPolicy;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\Ipsec\IpsecControlForm;
use FreeSense\Http\Ipsec\IpsecPage;
use FreeSense\Http\Ipsec\IpsecSettingsForm;
use FreeSense\Http\Ipsec\IpsecTunnelForm;
use FreeSense\Http\ScalarInput;
use FreeSense\Vpn\Ipsec\IpsecSection;
use FreeSense\Vpn\Ipsec\TunnelCatalog;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function formCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

function formReject(callable $run, int $status, ?string $field = null): void {
	try {
		$run();
	} catch (FormError $error) {
		formCheck($error->status === $status && ($field === null || isset($error->fields[$field])), 'Unexpected refusal: ' . $error->getMessage() . ' ' . json_encode($error->fields));
		return;
	}
	throw new RuntimeException('Expected an IPsec form refusal.');
}

/* Fixture in the 2.0 store format: the 1.2 ipsec section plus interfaces for the editors' choices. */
$fixture = (string)file_get_contents(__DIR__ . '/fixtures/ipsec/config-1.2-ipsec.xml');
$fixture = str_replace('<freesense format="2.0">', '<freesense format="2.0"><interfaces><wan><enable/><if>vtnet0</if><descr>WAN</descr><ipaddr>192.0.2.1</ipaddr>'
	. '<subnet>24</subnet></wan><lan><enable/><if>vtnet1</if><descr>LAN</descr><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet></lan></interfaces>', $fixture);
$dir = sys_get_temp_dir() . '/fs20-ipsec-forms-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->initialize();
	$store->save($fixture);
	$outside = static function () use ($store): string {
		$doc = $store->document();
		foreach (iterator_to_array($doc->getElementsByTagName('ipsec')) as $node) {
			$node->parentNode->removeChild($node);
		}
		return $doc->saveXML();
	};
	$before = $outside();
	$submit = static function (object $form, array $body) use ($store): array {
		$values = FormInput::read(['CONTENT_TYPE' => 'application/json'], $form->schema($store->document()), json_encode($body, JSON_THROW_ON_ERROR));
		return $form->execute($store, $values, static fn() => null);
	};
	$reader = new IpsecPage();
	$read = static fn(string $path, array $query = []): array => $reader->read($store, $store->document(), '/api/v1' . $path, $query)->packet()['body']['data'] ?? [];

	/* Every descriptor passes the shared validator (types, sizes, required flags). */
	foreach ([...IpsecTunnelForm::cases(), ...IpsecSettingsForm::cases(), ...IpsecControlForm::cases()] as $form) {
		foreach ($form->schema($store->document())['fields'] as $name => $field) {
			ScalarInput::validateDescriptor($field);
			formCheck(is_bool($field['required'] ?? null), "{$form->value}.$name has no explicit required flag.");
		}
	}

	/* The list read: nested phase 2 rows, no secrets. */
	$list = $read('/vpn/ipsec');
	formCheck(count($list['rows']) === 5 && count($list['rows'][0]['phase2']) === 2 && $list['rows'][3]['mobile'] === true, 'The tunnel list misses rows.');
	formCheck(!preg_match('/psk-0123456789|vti-psk|eap-secret|group-psk|radius-test-secret/', json_encode($list)), 'The tunnel list leaked a secret.');

	/* Edit phase 1 through the editor read and save it back unchanged: the stored section stays equal. */
	$editor = $read('/vpn/ipsec/phase1/edit/1');
	formCheck($editor['pskSet'] === true && $editor['values']['pskey'] === '' && $editor['values']['remotegw'] === '198.51.100.2', 'Phase 1 editor values are wrong or show the key.');
	$sectionBefore = (new IpsecSection($store->document()))->phase1ById('1');
	$receipt = $submit(IpsecTunnelForm::SavePhase1, ['revision' => $list['revision'], 'ikeid' => '1'] + $editor['values']);
	formCheck($receipt['ikeid'] === '1', 'Phase 1 save did not return the ikeid.');
	$sectionAfter = (new IpsecSection($store->document()))->phase1ById('1');
	foreach (['pre-shared-key', 'remote-gateway', 'encryption', 'dpd_delay', 'dpd_maxfail', 'lifetime', 'authentication_method', 'descr', 'myid_type',
		'peerid_type', 'mobike'] as $key) {
		formCheck(($sectionAfter[$key] ?? null) === ($sectionBefore[$key] ?? null), "Saving the unchanged phase 1 editor changed $key.");
	}
	formCheck($outside() === $before, 'An IPsec save changed sections outside ipsec.');

	/* Stale revision and field errors. */
	formReject(fn() => $submit(IpsecTunnelForm::SavePhase1, ['revision' => $list['revision'], 'ikeid' => '1'] + $editor['values']), 409);
	$revision = TunnelCatalog::revision($store->document());
	formReject(fn() => $submit(IpsecTunnelForm::SavePhase1, ['revision' => $revision, 'ikeid' => '1', 'remotegw' => 'not a host!'] + $editor['values']), 422, 'remotegw');

	/* Phase 2 add for phase 1 #3 (VTI), list actions, then Apply off FreeBSD is refused cleanly. */
	$p2 = $read('/vpn/ipsec/phase2/edit', ['ikeid' => '2']);
	$add = $submit(IpsecTunnelForm::SavePhase2, ['revision' => $revision, 'ikeid' => '2', 'uniqid' => '']
		+ ['remoteid_address' => '10.32.0.0', 'remoteid_netbits' => '24'] + $p2['values']);
	formCheck(strlen($add['uniqid']) === 13, 'A new phase 2 has no uniqid.');
	$revision = TunnelCatalog::revision($store->document());
	$submit(IpsecTunnelForm::Action, ['revision' => $revision, 'action' => 'toggle-phase2', 'target' => $add['uniqid']]);
	formCheck(IpsecSection::flag(IpsecSection::element(TunnelCatalog::phase2Element($store->document(), $add['uniqid'])), 'disabled'), 'Toggle did not disable the phase 2.');
	$revision = TunnelCatalog::revision($store->document());
	$submit(IpsecTunnelForm::Action, ['revision' => $revision, 'action' => 'delete-phase2', 'target' => $add['uniqid']]);
	formReject(fn() => $submit(IpsecTunnelForm::Action, ['revision' => TunnelCatalog::revision($store->document()), 'action' => 'delete-phase1', 'target' => '99']), 422, 'target');
	if (PHP_OS !== 'FreeBSD') {
		formReject(fn() => $submit(IpsecTunnelForm::Apply, ['revision' => TunnelCatalog::revision($store->document())]), 503);
	}

	/* Mobile clients, keys and advanced settings through their forms. */
	$mobile = $read('/vpn/ipsec/mobile');
	$submit(IpsecSettingsForm::SaveMobile, ['revision' => $mobile['revision'], 'dns_server3' => '192.0.2.13'] + $mobile['values']);
	formCheck(IpsecSection::str((new IpsecSection($store->document()))->client(), 'dns_server3') === '192.0.2.13', 'The mobile save lost a DNS server.');
	$keys = $read('/vpn/ipsec/keys');
	formCheck(!str_contains(json_encode($keys), 'eap-secret-1'), 'The key list leaked a key.');
	$submit(IpsecSettingsForm::SaveKey, ['revision' => $keys['revision'], 'id' => '', 'ident' => 'dave', 'type' => 'PSK', 'psk' => 'dave-key', 'ident_type' => 'none',
		'pool_address' => '', 'pool_netbits' => '', 'dns_address' => '']);
	$keys = $read('/vpn/ipsec/keys');
	formCheck(count($keys['rows']) === 3, 'The key was not added.');
	$submit(IpsecSettingsForm::RemoveKey, ['revision' => $keys['revision'], 'id' => '2']);
	$advanced = $read('/vpn/ipsec/advanced');
	$advancedBody = ['revision' => $advanced['revision'], 'dns_interval' => '90'] + $advanced['values'];
	if (PHP_OS === 'FreeBSD') {
		/* On FreeBSD the form applies IPsec natively after the save (charon, VTI, firewall); store the validated values only. */
		$advancedValues = FormInput::read(['CONTENT_TYPE' => 'application/json'], IpsecSettingsForm::SaveAdvanced->schema($store->document()),
			json_encode($advancedBody, JSON_THROW_ON_ERROR));
		$store->editDocument(static fn(\DOMDocument $document): bool => \FreeSense\Vpn\Ipsec\AdvancedSettingsEditor::save($document, $advancedValues));
		$result = ['message' => 'stored'];
	} else {
		$result = $submit(IpsecSettingsForm::SaveAdvanced, $advancedBody);
	}
	formCheck((new IpsecSection($store->document()))->text('dns-interval') === '90' && isset($result['message']), 'Advanced save failed.');
	formCheck($outside() === $before, 'The settings saves changed sections outside ipsec.');

	/* Status control: an unknown connection is a field error. */
	formReject(fn() => $submit(IpsecControlForm::Control, ['action' => 'connect', 'type' => 'ike', 'conid' => 'con1;reboot']), 422, 'conid');
	formCheck(IpsecControlForm::children(new IpsecSection($store->document()), 'all', 'con2') === [['child', 'con2_3'], ['child', 'con2_4']]
		&& IpsecControlForm::children(new IpsecSection($store->document()), 'all', 'con1') === [['child', 'con1']], 'Connect all children expands wrongly.');

	/* Firewall input: permits, enc0 and NAT/BINAT from the stored tunnels; journal round trip. */
	$doc = $store->document();
	$policy = IpsecPolicy::fromDocument($doc);
	formCheck($policy !== null, 'No IPsec firewall input.');
	$again = IpsecPolicy::fromInput(json_decode(json_encode($policy->input), true));
	formCheck($again->filter() === $policy->filter() && $again->translation() === $policy->translation(), 'The journaled IPsec input does not render the same rules.');
	$text = $policy->filter();
	formCheck(str_contains($text, 'pass in on vtnet0 proto udp from 198.51.100.2 to (self) port = 500 keep state label "IPsec: Site A - inbound isakmp"')
		&& str_contains($text, 'pass in on vtnet0 proto esp from 198.51.100.2 to (self) keep state')
		&& str_contains($text, 'pass in on vtnet0 proto udp from any to (self) port = 4500')
		&& str_contains($text, 'pass in on vtnet0 proto ah from any to (self)')
		&& str_contains($policy->internalPass(), 'pass out on enc0 all keep state') && !str_contains($text, 'enc0')
		&& !str_contains($text, '198.51.100.77'), 'IPsec permits or the enc0 pass are wrong.');
	formCheck(str_contains($policy->translation(), 'binat on enc0 from 192.168.10.0/24 to 10.21.0.5/32 -> 172.31.10.0/24')
		&& str_contains($policy->translation(), 'nat on vtnet0 inet from 10.7.200.0/24 to any -> (vtnet0:0)'), 'IPsec NAT or mobile pool NAT is wrong.');
	try {
		IpsecPolicy::fromInput(['ike' => '500', 'natt' => '4500', 'peers' => [['device' => 'vtnet0;', 'peer' => 'any', 'out' => false, 'ike_out' => '500',
			'natt_out' => '4500', 'esp' => true, 'ah' => false, 'label' => 'x']], 'nat' => [], 'pools' => []]);
		throw new RuntimeException('A tampered journal device was accepted.');
	} catch (InvalidArgumentException) {}
	/* VTI assignability: the VTI device of an enabled tunnel is offered (with its 1.2 label) before Apply has created it. */
	formCheck(\FreeSense\Network\Interfaces\InterfaceAssignments::plannedVti($doc) === ['ipsec5' => 'IPsec VTI: Routed C'], 'The planned VTI device or its label is wrong.');
	formCheck(in_array('ipsec5', \FreeSense\Network\Interfaces\InterfaceAssignments::selectablePorts([], false, ['ipsec5' => 'IPsec VTI: Routed C']), true)
		&& \FreeSense\Network\Interfaces\InterfaceBinding::validDevice('ipsec5'), 'A planned VTI device is not assignable.');

	/* The IPsec rules tab: an ordinary rule on the enc0 role is offered, validated and compiled on enc0 next to the IPsec permits. */
	$choices = \FreeSense\Firewall\IngressLinks::choices($doc);
	formCheck(in_array('enc0', $choices['ingressRoles'], true) && in_array('enc0', $choices['ingressPassRoles']['inet'], true), 'The IPsec rules tab is not offered.');
	$fw = $doc->createElement('firewall');
	$fwRule = $fw->appendChild($doc->createElement('rule'));
	foreach (['id' => '11111111111111111111111111111111', 'interface' => 'enc0', 'action' => 'pass', 'enabled' => 'true', 'source' => 'any', 'destination' => 'any'] as $k => $v) {
		$fwRule->setAttribute($k, $v);
	}
	$doc->documentElement->appendChild($fw);
	$candidate = \FreeSense\Firewall\Activation\SavedCandidate::fromDocument($doc);
	formCheck(str_contains($candidate->text, ' on enc0 ') && str_contains($candidate->text, 'inbound isakmp') && isset($candidate->input()['ipsec']),
		'The enc0 rule or the IPsec permits are missing from the compiled policy.');
	formCheck(\FreeSense\Firewall\Activation\SavedCandidate::fromInput($candidate->ruleRevision, $candidate->natRevision, $candidate->input())->text === $candidate->text,
		'The confirmed generation with IPsec does not re-render identically from its journal input.');
	$disabled = clone $doc;
	foreach (iterator_to_array($disabled->getElementsByTagName('phase1')) as $p1node) {
		$p1node->appendChild($disabled->createElement('disabled'));
	}
	formCheck(!in_array('enc0', \FreeSense\Firewall\IngressLinks::choices($disabled)['ingressRoles'], true)
		&& \FreeSense\Firewall\Automatic\IpsecPolicy::fromDocument($disabled) === null,
		'With every phase 1 disabled the IPsec tab or permits remain.');
} finally {
	exec('rm -rf ' . escapeshellarg($dir));
}
echo "IPsec forms (descriptors, list/editor reads without secrets, round-trip saves, refusals, list actions, settings tabs, control) and firewall input passed.\n";
