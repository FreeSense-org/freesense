<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Firewall\Automatic\DefaultRuleLogging;
use FreeSense\Firewall\Automatic\HostDefaults;
use FreeSense\Firewall\Activation\SavedCandidate;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

/* The automatic 1.2 default rules owned by Firewall\Automatic\HostDefaults (planning/default-rules.md). Synthetic configurations only. */
function hostCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

$base = static fn(string $system = '', string $wan = '<ipaddr>dhcp</ipaddr>'): string => '<freesense format="2.0"><system>' . $system . '</system><interfaces>'
	. '<lan><enable/><if>em0</if><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet></lan><wan><enable/><if>em1</if>' . $wan . '</wan></interfaces></freesense>';

// Defaults: link-local and port 0 blocks (IPv4 and IPv6), the firewall host's own traffic, no routed rule for a DHCP WAN.
$doc = ConfigurationDocument::parse($base());
$host = HostDefaults::fromDocument($doc);
hostCheck($host->input === ['apipa' => true, 'ipv6' => true, 'routes' => [], 'antispoof' => ['em0', 'em1'], 'bypass' => [], 'bogons' => []],
	'Default input: ' . json_encode($host->input));
$blocks = $host->blocks(new DefaultRuleLogging());
hostCheck(substr_count($blocks, "\n") === 16 && str_contains($blocks, "block drop in on ! em0 inet from (em0:network) to any label \"fs:antispoof\"\n")
	&& str_contains($blocks, "block drop in inet from (em0) to any label \"fs:antispoof\"\n")
		&& str_contains($blocks, "block drop in on em0 inet6 from (em0) to any label \"fs:antispoof\"\n")
		&& str_contains($blocks, "block drop in log quick inet from 169.254.0.0/16 to any label \"fs:linklocal4\"\n")
	&& str_contains($blocks, "block drop quick inet6 proto udp from any to any port = 0 label \"fs:port0\"\n") && !str_contains($blocks, '{'), 'Blocks: ' . $blocks);
$passes = $host->passes(new DefaultRuleLogging(pass: true));
hostCheck($passes === "pass out log inet from (self) to any keep state allow-opts label \"fs:self-out\"\n"
	. "pass out log inet6 from (self) to any keep state allow-opts label \"fs:self-out\"\n", 'Passes: ' . $passes);
hostCheck(str_contains($host->blocks(new DefaultRuleLogging(block: true)), 'block drop in log quick inet from 169.254.0.0/16'), 'Block logging is not honoured.');
// The pinned log switches silence the link-local and bogon blocks alone (System Logs > Settings, `nologlinklocal4`, `nologbogons`).
$quiet = HostDefaults::fromDocument(ConfigurationDocument::parse(str_replace('</freesense>', '<syslog><nologlinklocal4/></syslog></freesense>', $base())));
hostCheck($quiet->input['quiet'] === ['linklocal4'] && str_contains($quiet->blocks(new DefaultRuleLogging(block: true)), 'block drop in quick inet from 169.254.0.0/16')
	&& str_contains($quiet->blocks(new DefaultRuleLogging(block: true)), 'block drop log quick inet proto tcp from any port = 0'), 'nologlinklocal4 is not honoured.');
$both = HostDefaults::fromDocument(ConfigurationDocument::parse(str_replace('</freesense>', '<syslog><nologlinklocal4/><nologbogons/></syslog></freesense>', $base())));
hostCheck($both->input['quiet'] === ['bogons', 'linklocal4'] && HostDefaults::fromInput($both->input)->input === $both->input, 'The quiet list does not survive the journal.');
try {
	HostDefaults::fromInput(['quiet' => ['port0']] + $host->input);
	hostCheck(false, 'A tampered quiet list was accepted.');
} catch (InvalidArgumentException) {
}

// Toggles: "Disable blocking of IPv4 link-local" (no_apipa_block) and Allow IPv6 off.
$off = HostDefaults::fromDocument(ConfigurationDocument::parse($base('<no_apipa_block/>')));
hostCheck(!str_contains($off->blocks(new DefaultRuleLogging()), '169.254'), 'no_apipa_block still blocks link-local.');
$v4 = HostDefaults::fromDocument(ConfigurationDocument::parse($base('<ipv6allow>false</ipv6allow>')));
if ($v4->input['ipv6'] === false) {
	hostCheck(!str_contains($v4->blocks(new DefaultRuleLogging()) . $v4->passes(new DefaultRuleLogging()), 'inet6'), 'IPv6 rules remain while IPv6 is not allowed.');
}

// A reviewed static WAN gateway: the host's own traffic from the WAN address leaves through it (1.2 route-to per uplink).
$static = HostDefaults::fromDocument(ConfigurationDocument::parse($base('', '<ipaddr>198.51.100.2</ipaddr><subnet>24</subnet><upstream4>198.51.100.1</upstream4>')));
hostCheck($static->input['routes'] === [['device' => 'em1', 'gateway' => '198.51.100.1', 'family' => 'inet']], 'Routes: ' . json_encode($static->input['routes']));
hostCheck(str_contains($static->passes(new DefaultRuleLogging()),
	'pass out route-to (em1 198.51.100.1) inet from (em1) to !(em1:network) keep state allow-opts label "fs:self-route"'),
	'The routed self rule is missing.');

// Tampered journal input is refused.
$valid = ['apipa' => true, 'ipv6' => true, 'routes' => [], 'antispoof' => [], 'bypass' => [], 'bogons' => []];
foreach ([['apipa' => true, 'ipv6' => true], ['apipa' => 'yes'] + $valid,
	['routes' => [['device' => 'em1;', 'gateway' => '198.51.100.1', 'family' => 'inet']]] + $valid,
	['routes' => [['device' => 'em1', 'gateway' => '2001:db8::1', 'family' => 'inet']]] + $valid,
	['antispoof' => ['em0 ']] + $valid, ['bypass' => [['device' => 'em1', 'network' => '10.0.0.0/8 to any', 'family' => 'inet']]] + $valid,
	['bypass' => [['device' => 'em1', 'network' => '2001:db8::/48', 'family' => 'inet']]] + $valid] as $bad) {
	$bad = array_merge(['apipa' => null, 'ipv6' => null, 'routes' => null, 'antispoof' => null, 'bypass' => null, 'bogons' => null], $bad);
	if (in_array(null, $bad, true)) $bad = array_filter($bad, static fn($v): bool => $v !== null);
	try {
		HostDefaults::fromInput($bad);
		throw new LogicException('Accepted ' . json_encode($bad));
	} catch (InvalidArgumentException) {
	}
}

// "Bypass firewall rules for traffic on the same interface": sloppy passes between a static route network and the gateway interface subnet.
$routed = ConfigurationDocument::parse('<freesense format="2.0"><system/><filter><bypassstaticroutes/></filter><interfaces>'
	. '<lan><enable/><if>em0</if><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet></lan><wan><enable/><if>em1</if><ipaddr>dhcp</ipaddr></wan></interfaces>'
	. '<static_routing><gateway><id>' . str_repeat('a', 32) . '</id><enabled>1</enabled><name>LANGW</name><role>lan</role><address>192.168.1.254</address></gateway>'
	. '<route><id>' . str_repeat('b', 32) . '</id><enabled>1</enabled><destination>10.20.0.0/16</destination><gateway>' . str_repeat('a', 32)
		. '</gateway></route></static_routing></freesense>');
$bypass = HostDefaults::fromDocument($routed);
hostCheck($bypass->input['bypass'] === [['device' => 'em0', 'network' => '10.20.0.0/16', 'family' => 'inet']], 'Bypass input: ' . json_encode($bypass->input['bypass']));
hostCheck(str_contains($bypass->blocks(new DefaultRuleLogging()),
	"pass quick on em0 inet proto tcp from (em0:network) to 10.20.0.0/16 flags any keep state (sloppy) label \"fs:staticroutes\"")
	&& substr_count($bypass->blocks(new DefaultRuleLogging()), 'fs:staticroutes') === 4, 'Static route bypass rules.');

// A host route (/32) is journaled in PF's canonical form and accepted.
$single = HostDefaults::fromDocument(ConfigurationDocument::parse(str_replace('10.20.0.0/16', '10.20.0.7/32', $routed->saveXML())));
hostCheck(array_column($single->input['bypass'], 'network') === ['10.20.0.7'], 'Host route bypass: ' . json_encode($single->input['bypass']));

// In the compiled policy: blocks right after the loopback pass, passes last; the journal re-renders the same text.
$candidate = SavedCandidate::fromDocument($doc);
$lines = explode("\n", rtrim($candidate->text, "\n"));
$loop = array_search('pass quick on lo0 all', $lines, true);
hostCheck($loop !== false && str_contains($lines[$loop + 1], 'fs:linklocal4') && str_contains(end($lines), 'fs:self-out'), 'Rule placement: ' . $candidate->text);
hostCheck(($candidate->input()['host_defaults'] ?? null) === $host->input, 'The host rules are not journaled.');
hostCheck(SavedCandidate::fromInput($candidate->ruleRevision, $candidate->natRevision, $candidate->input())->text === $candidate->text, 'Journal replay differs.');
// A generation confirmed before this owner existed (no journal key) re-renders without the host rules.
$old = $candidate->input();
unset($old['host_defaults']);
hostCheck(!str_contains(SavedCandidate::fromInput($candidate->ruleRevision, $candidate->natRevision, $old)->text, 'fs:self-out'), 'Old journals changed.');
echo "HostDefaultsTest OK\n";

// "allow access to DHCPv6 server" on the interfaces that serve DHCPv6; nothing extra otherwise (journal form unchanged).
$v6doc = ConfigurationDocument::parse('<freesense format="2.0"><system/><interfaces>'
	. '<lan><enable/><if>em0</if><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet><ipaddrv6>track6</ipaddrv6><track6-interface>wan</track6-interface></lan>'
	. '<wan><enable/><if>em1</if><ipaddr>dhcp</ipaddr><ipaddrv6>dhcp6</ipaddrv6></wan></interfaces><dhcpdv6><lan><enable/></lan></dhcpdv6></freesense>');
$served = HostDefaults::fromDocument($v6doc);
hostCheck(($served->input['dhcp6'] ?? null) === ['em0'] && !isset(HostDefaults::fromDocument($doc)->input['dhcp6']), 'DHCPv6 devices: ' . json_encode($served->input));
$text = $served->blocks(new DefaultRuleLogging());
hostCheck(str_contains($text, "pass quick on em0 inet6 proto udp from fe80::/10 to ff02::/16 port = 547 label \"fs:dhcpv6\"\n")
	&& substr_count($text, 'fs:dhcpv6') === 4 && HostDefaults::fromInput($served->input)->blocks(new DefaultRuleLogging()) === $text, 'DHCPv6 server permits.');
hostCheck(($served->input['icmp6'] ?? false) === true && !isset(HostDefaults::fromDocument($doc)->input['icmp6'])
	&& str_contains($text, "pass quick inet6 proto ipv6-icmp from any to any icmp6-type neighbradv keep state label \"fs:icmp6\"\n"), '1.2 ICMPv6 operation rules.');
echo "DHCPv6 server permits passed.\n";
