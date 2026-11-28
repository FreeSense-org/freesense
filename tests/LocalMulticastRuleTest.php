<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Validate and compile local multicast rows in the same order as pre-existing transit rules. */
use FreeSense\Firewall\MulticastLinks;
use FreeSense\Firewall\Activation\PolicyPreview;
use FreeSense\Firewall\PolicyRule;
use FreeSense\Network\IpLiteral;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function confirmLocalRule(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}
function refuseLocalRule(callable $work): void {
	try {
		$work();
	} catch (InvalidArgumentException) {
		return;
	}
	throw new RuntimeException('An invalid multicast permission was accepted.');
}

$incoming = ['action' => 'pass', 'traffic' => 'local-in', 'interface' => 'lan', 'source' => 'link',
	'destination' => '224.0.0.251', 'protocol' => 'udp', 'destination_port' => 5353];
$narrow = array_replace($incoming, ['action' => 'block', 'log' => true, 'source_port' => 1024, 'source_port_end' => 1025]);
$outgoing = array_replace($incoming, ['traffic' => 'local-out', 'interface' => 'opt3', 'source' => 'interface', 'source_port' => 5353]);
$ipv6 = array_replace($incoming, ['family' => 'inet6', 'interface' => 'opt3', 'destination' => 'FF12::fb']);
$transit = ['action' => 'pass', 'source' => '192.0.2.10', 'destination' => '198.51.100.3'];
$preview = new PolicyPreview();
$old = "block drop all\npass quick on lo0 all\npass in quick on em0 inet from 192.0.2.10 to 198.51.100.3 tag FS_LAN_PASS keep state (floating)\n"
	. "pass out quick inet all tagged FS_LAN_PASS keep state (floating)\n";
confirmLocalRule($preview->render([$transit], 'em0') === $old && $preview->render([$transit + ['traffic' => 'transit']], 'em0') === $old,
	'Legacy transit generation bytes changed.');
confirmLocalRule(PolicyRule::fromRecord($transit + ['traffic' => 'transit'], 1)->record() === $transit,
	'The explicit transit selector must canonicalize to the legacy input.');
foreach ([$incoming, $narrow, $outgoing, $ipv6] as $row) {
	$normalized = PolicyRule::fromRecord($row, 1)->record();
	confirmLocalRule(PolicyRule::fromRecord($normalized, 1)->record() === $normalized, 'A canonical record did not round-trip.');
}
$stored = array_replace($incoming, ['destination_port' => '5353', 'destination_port_end' => '5353']);
confirmLocalRule(PolicyRule::fromRecord($stored, 1, true)->record() === PolicyRule::fromRecord($incoming, 1)->record(),
	'Identical XML port endpoints must collapse to a single UDP port.');
foreach (['224.0.0.0', '224.0.0.255', 'ff02::fb', 'FF12::123'] as $group) {
	confirmLocalRule(IpLiteral::parse($group)->isLinkLocalMulticast(), 'A valid link-scope group was refused.');
}
foreach (['224.0.1.0', '239.255.255.255', 'ff01::fb', 'ff05::fb', '224.0.0.251/32', 'ff02::fb/128', 'fe80::1'] as $other) {
	confirmLocalRule(!IpLiteral::parse($other)->isLinkLocalMulticast(), 'Only an exact link-scope multicast group is accepted.');
}
foreach ([['traffic' => null], ['traffic' => 'any'], ['traffic' => 'transit'], ['traffic' => 'local-out'], ['source' => 'any'],
	['source' => '@Desks'], ['source' => '192.0.2.0/24'], ['source' => 'interface'], ['interface' => 'wan'],
	['interface' => 'em0'], ['interface' => 'opt01'], ['interface' => null], ['family' => 'inet6'],
	['destination' => '@Group'], ['destination' => 'any'], ['destination' => '224.0.0.251/32'], ['destination' => '224.0.1.1'],
	['destination' => 'ff02::fb%em0', 'family' => 'inet6'], ['destination' => 'ff0e::fb', 'family' => 'inet6'],
	['protocol' => 'tcp/udp'], ['protocol' => 'icmp'], ['icmp_types' => [8]], ['destination_port' => 0],
	['destination_port_end' => 5354], ['source_port_end' => 80], ['extra' => 'unrecognized']] as $bad) {
	refuseLocalRule(fn () => PolicyRule::fromRecord(array_replace($incoming, $bad), 1));
}
foreach (['interface','protocol','destination_port','source','destination'] as $field) {
	$row = $incoming;
	unset($row[$field]);
	refuseLocalRule(fn () => PolicyRule::fromRecord($row, 1));
}
refuseLocalRule(fn () => $preview->render([$incoming], 'em0'));
if ($preview->render([$transit + ['interface' => 'lan']], 'em0') !== $preview->render([$transit], 'em0')) {
	throw new RuntimeException('An explicit LAN selection changed an ordinary rule.');
}

$rows = [$narrow, $incoming, $transit, $outgoing, $ipv6];
$links = MulticastLinks::fromInput(['lan' => ['device' => 'em0', 'network' => '192.0.2.0/24'], 'opt3' => ['device' => 'em1']], $rows);
$expected = <<<'PF'
block drop all
pass quick on lo0 all
block drop in log quick on em0 inet proto udp from 192.0.2.0/24 port 1024:1025 to 224.0.0.251 port 5353 no state label "fs12_local_lan"
pass in quick on em0 inet proto udp from 192.0.2.0/24 to 224.0.0.251 port 5353 no state label "fs12_local_lan"
pass in quick on em0 inet from 192.0.2.10 to 198.51.100.3 tag FS_LAN_PASS keep state (floating)
pass out quick on em1 inet proto udp from (em1) port 5353 to 224.0.0.251 port 5353 no state label "fs12_local_opt3"
pass in quick on em1 inet6 proto udp from fe80::/10 to FF12::fb port 5353 no state label "fs12_local_opt3"
pass out quick inet all tagged FS_LAN_PASS keep state (floating)
PF;
confirmLocalRule($preview->render($rows, 'em0', links: $links) === "$expected\n", 'Local rows must respect their position among transit rules.');
$sameDevice = array_replace($outgoing, ['interface' => 'opt6']);
$other = MulticastLinks::fromInput(['opt6' => ['device' => 'em1']], [$sameDevice]);
confirmLocalRule($preview->render([$outgoing], 'em0', links: $links) !== $preview->render([$sameDevice], 'em0', links: $other),
	'Changing the approved logical role on the same device must produce a new digest.');
confirmLocalRule(!str_contains($preview->render([$ipv6], 'em0', links: $links), 'FS_LAN_PASS'),
	'A local permission alone must never generate a transit egress permission.');
echo "LocalMulticastRuleTest OK\n";
