<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Firewall\Activation\PolicyPreview;
use FreeSense\Firewall\PolicyRule;
use FreeSense\Firewall\Activation\SavedCandidate;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

$expect = static function (bool $ok): void {
	if (!$ok) {
		throw new RuntimeException('Unexpected IPv6 firewall projection.');
	}
};
$v4 = ['action' => 'pass', 'source' => 'any', 'destination' => 'any'];
$v6 = ['action' => 'pass', 'source' => '2001:db8:1::/64', 'destination' => '2001:db8:2::7',
	'family' => 'inet6', 'protocol' => 'icmp', 'icmp_types' => [128, 129]];
$filter = new PolicyPreview();
$out = $filter->render([$v4, $v6], 'em0');
$expect($out === "block drop all\npass quick on lo0 all\npass in quick on em0 inet from any to any tag FS_LAN_PASS keep state (floating)\n"
	. "pass in quick on em0 inet6 proto ipv6-icmp from 2001:db8:1::/64 to 2001:db8:2::7 icmp6-type 128 tag FS_LAN_PASS keep state (floating)\n"
	. "pass in quick on em0 inet6 proto ipv6-icmp from 2001:db8:1::/64 to 2001:db8:2::7 icmp6-type 129 tag FS_LAN_PASS keep state (floating)\n"
	. "pass out quick inet all tagged FS_LAN_PASS keep state (floating)\npass out quick inet6 all tagged FS_LAN_PASS keep state (floating)\n");
$expect(PolicyRule::fromRecord($v4 + ['family' => 'inet'], 1)->record() === $v4);
$expect(PolicyRule::fromRecord($v6, 1)->record() === $v6);
$both = $filter->render([['action' => 'block', 'source' => 'any', 'destination' => '::/0', 'family' => 'inet6',
	'protocol' => 'tcp/udp', 'destination_port' => 53]], 'em0');
$expect(substr_count($both, ' to ::/0 port 53') === 2 && !str_contains($both, 'pass out'));
foreach ([['source' => '2001:db8::1/64'], ['source' => '192.0.2.1'], ['source' => 'fe80::1%em0'],
	['source' => '::/129'], ['destination' => 'host.example'], ['family' => null], ['family' => 'both'],
	['protocol' => 'udp'], ['source_port' => 80]] as $bad) {
	try {
		$filter->render([array_replace($v6, $bad)], 'em0');
		throw new RuntimeException('Accepted a mixed-family or invalid IPv6 rule.');
	} catch (InvalidArgumentException) {
	}
}
$doc = ConfigurationDocument::parse('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if></lan></interfaces><firewall>'
	. '<rule id="' . str_repeat('a', 32) . '" enabled="true" action="pass" family="inet6" source="any" destination="2001:db8::/57"'
	. ' protocol="tcp" destination_port="443"/></firewall></freesense>');
$candidate = SavedCandidate::fromDocument($doc);
$restored = SavedCandidate::fromInput($candidate->ruleRevision, $candidate->natRevision, $candidate->input());
$expect($restored->text === $candidate->text && str_contains($candidate->text, 'inet6 proto tcp from any to 2001:db8::/57 port 443')
	&& !str_contains($candidate->text, 'nat on') && !str_contains($candidate->text, 'pass out quick inet '));
echo "IPv6 family, host and subnet rules, ICMPv6 types, ordering, state and saved generation checks passed.\n";
