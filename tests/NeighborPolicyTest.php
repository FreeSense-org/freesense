<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Network\Interfaces\StaticIpv6;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

$doc = ConfigurationDocument::parse('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if>'
	. '<ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan><wan><enable/><if>em1</if>'
	. '<ipaddr>dhcp</ipaddr><upstream4>dhcp</upstream4></wan></interfaces><nat><outbound><mode>automatic</mode></outbound></nat>'
	. '<firewall><rule id="' . str_repeat('b', 32) . '" enabled="true" action="block" log="true" family="inet6"'
	. ' source="any" destination="any"/></firewall></freesense>');
$previous = SavedCandidate::fromDocument($doc);
StaticIpv6::save($doc, '2001:db8:1::1/64', '2001:db8:2::1/64', 'fe80::1');
$managed = SavedCandidate::fromDocument($doc);
$restore = static fn(array $input): SavedCandidate => SavedCandidate::fromInput($managed->ruleRevision, $managed->natRevision, $input);
$input = $managed->input();
$ordered = ['nat on em1 inet', 'block drop all', 'icmp6-type neighbrsol no state', 'block drop in log quick on em0 inet6',
	'pass out quick on em1 inet proto udp'];
$positions = array_map(static fn(string $part): int|false => strpos($managed->text, $part), $ordered);
$sorted = $positions;
sort($sorted);
if ($positions !== $sorted || in_array(false, $positions, true) || $restore($input)->text !== $managed->text
	|| $managed->discovery?->input() !== $input['nd6'] || array_key_exists('nd6', $previous->input())
	|| $restore($previous->input())->text !== $previous->text) {
	throw new RuntimeException('NAT, ND, user rules, DHCP and historical generations lost their confirmed order or content.');
}
foreach ([['lan' => 'em2'], ['dhcp' => 'em2'], ['nat' => ['device' => 'em2', 'network' => '192.0.2.0/24']], ['nd6' => null],
	['nd6' => ['lan' => $input['nd6']['lan'], 'wan' => $input['nd6']['lan']]]] as $invalid) {
	try {
		$restore(array_replace($input, $invalid));
	} catch (InvalidArgumentException) {
		continue;
	}
	throw new RuntimeException('A replayed control rule used a different set of assigned links.');
}
echo "Dual-stack control and filter generations replay in order, with consistent device ownership.\n";
