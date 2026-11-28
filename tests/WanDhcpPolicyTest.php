<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Firewall\Activation\SavedCandidate;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/fixtures/HostDefaultLines.php';

function checkWanPolicy(bool $ok, string $reason): void {
	if (!$ok) {
		throw new RuntimeException($reason);
	}
}

$lan = '<lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>';
$candidate = static fn(string $fields, string $nat = ''): SavedCandidate => SavedCandidate::fromDocument(
	ConfigurationDocument::parse('<freesense format="2.0"><interfaces>' . $lan . '<wan><enable/><if>em1</if>'
	. $fields . '</wan></interfaces>' . $nat . '</freesense>'));
$dynamic = $candidate('<ipaddr>dhcp</ipaddr><upstream4>dhcp</upstream4>');
$renew = "pass out quick on em1 inet proto udp from (em1) port 68 to any port 67 keep state (if-bound)\n";
checkWanPolicy(withoutHostDefaults($dynamic->text) === "block drop all\npass quick on lo0 all\n" . $renew && $dynamic->input()['dhcp'] === 'em1',
	'Only the explicitly managed DHCP WAN may renew from its local address.');
$restore = static fn(array $input): SavedCandidate => SavedCandidate::fromInput($dynamic->ruleRevision, $dynamic->natRevision, $input);
checkWanPolicy($restore($dynamic->input())->text === $dynamic->text, 'Confirmed renewal policy must survive recovery.');
$automatic = $candidate('<ipaddr>dhcp</ipaddr><upstream4>dhcp</upstream4>', '<nat><outbound><mode>automatic</mode></outbound></nat>');
checkWanPolicy($restore($automatic->input())->text === $automatic->text && str_ends_with(withoutHostDefaults($automatic->text), $renew),
	'Translation and renewal must coexist in the same transaction.');
$previous = ['lan' => 'em0', 'rules' => [], 'nat' => null];
foreach ([$restore($previous), $candidate('<ipaddr>dhcp</ipaddr>'),
	$candidate('<ipaddr>198.51.100.2</ipaddr><subnet>24</subnet><upstream4>198.51.100.1</upstream4>')] as $plain) {
	checkWanPolicy(withoutHostDefaults($plain->text) === "block drop all\npass quick on lo0 all\n" && array_diff_key($plain->input(), ['host_defaults' => true]) === $previous,
		'Previous confirmed inputs, unmanaged or static WAN must retain the original policy.');
}
foreach ([['dhcp' => 'em0'], ['dhcp' => 'lo0'], ['dhcp' => null], ['extra' => 'em1'],
	['dhcp' => 'em2', 'nat' => $automatic->input()['nat']]] as $bad) {
	try {
		$restore(array_replace($previous, $bad));
	} catch (InvalidArgumentException) {
		continue;
	}
	throw new RuntimeException('Invalid WAN DHCP compiler input accepted.');
}
echo "DHCP renewal rule, static and unmanaged WAN, NAT and historical generation replay verified.\n";
