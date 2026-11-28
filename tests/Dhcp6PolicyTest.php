<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Firewall\Automatic\NeighborDiscovery;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Network\RouterAdvertisement\RouterAdvertisement as Advertisement;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function d6Policy(bool $valid, string $message): void {
	if (!$valid) {
		throw new RuntimeException($message);
	}
}
function d6Denied(callable $operation): void {
	try {
		$operation();
	} catch (InvalidArgumentException | DomainException) {
		return;
	}
	throw new RuntimeException('Expected a refusal at line ' . debug_backtrace()[0]['line'] . '.');
}

// A DHCPv6 WAN (VLAN priority VO) with a LAN that tracks it: the firewall gets the dynamic links and the pinned client permits.
$xml = '<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet>'
	. '<ipaddrv6>track6</ipaddrv6><track6-interface>wan</track6-interface><track6-prefix-id>0</track6-prefix-id></lan>'
	. '<wan><enable/><if>em1</if><ipaddr>dhcp</ipaddr><ipaddrv6>dhcp6</ipaddrv6><dhcp6-ia-pd-len>8</dhcp6-ia-pd-len><dhcp6vlanenable/><dhcp6cvpt>vo</dhcp6cvpt></wan>'
	. '</interfaces><firewall><rule id="' . str_repeat('b', 32) . '" enabled="true" action="pass" source="any" destination="any" family="inet6"/></firewall></freesense>';
$doc = ConfigurationDocument::parse($xml);
$nd = NeighborDiscovery::fromDocument($doc);
d6Policy($nd !== null && $nd->dynamic() && $nd->lanDevice === 'em0' && $nd->wanDevice === 'em1', 'Dynamic discovery links.');
d6Policy($nd->input() === ['lan' => ['device' => 'em0', 'network' => 'dynamic'], 'wan' => ['device' => 'em1', 'network' => 'dynamic'],
	'clients' => [['device' => 'em1', 'prio' => 5]]], 'Input: ' . json_encode($nd->input()));
$text = $nd->render();
foreach (['pass in quick on em1 inet6 proto udp from fe80::/10 port 546 to fe80::/10 port 546',
	'pass in quick on em1 inet6 proto udp from any port 547 to any port 546',
	'pass out quick on em1 inet6 proto udp from any port 546 to any port 547 set prio 5',
	'pass in quick on em1 inet6 proto ipv6-icmp from fe80::/10 to ff02::1 icmp6-type routeradv no state',
	'pass out quick on em1 inet6 proto ipv6-icmp from fe80::/10 to ff02::2 icmp6-type routersol no state',
	'pass in quick on em0 inet6 proto ipv6-icmp from (em0:network) to (em0) icmp6-type neighbrsol no state',
	'pass in quick on em1 inet6 proto ipv6-icmp from (em1:network) to ff02::1 icmp6-type neighbradv no state'] as $line) {
	d6Policy(str_contains($text, $line . "\n"), "Missing rule: $line\n$text");
}
d6Policy(NeighborDiscovery::fromInput($nd->input())->render() === $text, 'Journal replay of the dynamic links.');
foreach ([['lan' => $nd->input()['lan'], 'wan' => $nd->input()['wan']], // dynamic without client permit
	$nd->input() + ['other' => 1], ['clients' => [['device' => 'em1', 'prio' => 9]]] + $nd->input(), ['clients' => [['device' => 'em1', 'prio' => 5, 'x' => 1]]] + $nd->input(),
	['clients' => []] + $nd->input(), ['clients' => [['device' => 'em0', 'prio' => null]]] + $nd->input(),
	['clients' => [['device' => 'em1', 'prio' => null], ['device' => 'em1', 'prio' => null]]] + $nd->input(),
	['lan' => ['device' => 'em0', 'network' => '2001:db8:1::/64']] + $nd->input()] as $bad) {
	d6Denied(fn() => NeighborDiscovery::fromInput($bad));
}

// The whole candidate: the client permits come right after the loopback pass and before user rules; recovery replays them.
$candidate = SavedCandidate::fromDocument($doc);
d6Policy($candidate->discovery?->dynamic() === true && str_contains($candidate->text, 'port 546 to any port 547 set prio 5'), "Candidate:\n" . $candidate->text);
d6Policy(strpos($candidate->text, 'port 547 to any port 546') < strpos($candidate->text, 'tag FS_LAN_PASS'), 'Client permits precede transit.');
$replay = SavedCandidate::fromInput($candidate->ruleRevision, $candidate->natRevision, $candidate->input());
d6Policy($replay->text === $candidate->text, 'Recovery changed the candidate.');
file_put_contents(sys_get_temp_dir() . '/fs-dhcp6-policy.pf', $candidate->text);

// LAN router advertisements for the tracking LAN: radvd "prefix ::/64", the RA permit scoped to (em0:network).
$draft = Advertisement::snapshot($doc);
d6Policy($draft['device'] === 'em0' && $draft['network'] === Advertisement::TRACKED && $draft['bindingValid'], 'Tracked RA draft: ' . json_encode($draft));
$observe = static fn(string $device): string => 'fe80::12';
Advertisement::edit($doc, $draft['revision'], 'unmanaged', 'normal', ['2001:db8::53'], $observe);
$native = Advertisement::fromDocument($doc)->render();
d6Policy(str_contains($native, "\tprefix ::/64 {\n") && str_contains($native, 'AdvRASrcAddress { fe80::12; };'), "radvd:\n$native");
$withRa = SavedCandidate::fromDocument($doc);
d6Policy(str_contains($withRa->text, 'pass out quick on em0 inet6 proto ipv6-icmp from fe80::12 to (em0:network) icmp6-type routeradv no state')
	&& SavedCandidate::fromInput($withRa->ruleRevision, $withRa->natRevision, $withRa->input())->text === $withRa->text, "RA permit:\n" . $withRa->text);
$withRa->advertisement->requireAssignments($doc);

// The LAN stops tracking: the approved advertisement no longer matches the saved assignment.
$changed = ConfigurationDocument::parse($doc->saveXML());
$lan = (new DOMXPath($changed))->query('/freesense/interfaces/lan/ipaddrv6')->item(0);
$lan->textContent = 'none';
d6Denied(fn() => $withRa->advertisement->requireAssignments($changed));
d6Policy(Advertisement::trackedLan($changed) === null, 'A LAN that no longer tracks is not tracked.');

// SLAAC WAN without a tracking LAN still gets the client permits (information request for name servers) and dynamic links.
$slaac = ConfigurationDocument::parse(str_replace(['<ipaddrv6>dhcp6</ipaddrv6>', '<ipaddrv6>track6</ipaddrv6>'], ['<ipaddrv6>slaac</ipaddrv6>', ''], $xml));
d6Policy(NeighborDiscovery::fromDocument($slaac)?->input()['clients'] === [['device' => 'em1', 'prio' => 5]],
	'SLAAC gets the permits with the VLAN priority, as 1.2 filter.inc did.');
// No DHCPv6/SLAAC WAN and no static routing: nothing changes for IPv4-only configurations.
d6Policy(NeighborDiscovery::fromDocument(ConfigurationDocument::parse(str_replace('<ipaddrv6>dhcp6</ipaddrv6>', '', $xml))) === null, 'IPv4-only WAN gets no IPv6 links.');
// An OPT interface with DHCPv6 gets its own client permits and dynamic ND (1.2 filter.inc added them for every DHCPv6/SLAAC
// interface), also when the WAN itself is not DHCPv6.
$opt = ConfigurationDocument::parse(str_replace(['<ipaddrv6>dhcp6</ipaddrv6>', '</interfaces>'],
	['', '<opt1><enable/><if>em2</if><ipaddrv6>dhcp6</ipaddrv6></opt1></interfaces>'], $xml));
$optNd = NeighborDiscovery::fromDocument($opt);
d6Policy($optNd?->input()['clients'] === [['device' => 'em2', 'prio' => null]], 'OPT client: ' . json_encode($optNd?->input()));
$optText = $optNd->render();
foreach (['pass out quick on em2 inet6 proto udp from any port 546 to any port 547', 'pass in quick on em2 inet6 proto udp from any port 547 to any port 546',
	'pass in quick on em2 inet6 proto ipv6-icmp from fe80::/10 to ff02::1 icmp6-type routeradv no state',
	'pass in quick on em2 inet6 proto ipv6-icmp from (em2:network) to (em2) icmp6-type neighbrsol no state'] as $line) {
	d6Policy(str_contains($optText, $line . "\n"), "Missing OPT rule: $line");
}
d6Policy(!str_contains($optText, 'on em1 inet6 proto udp'), 'A WAN without DHCPv6 gets no client permit.');
d6Policy(NeighborDiscovery::fromInput($optNd->input())->render() === $optText, 'OPT journal replay.');
echo "DHCPv6 client firewall checks passed.\n";
