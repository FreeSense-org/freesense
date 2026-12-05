<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Firewall\Activation\PolicyPreview;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Firewall\PolicyRule;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function dsCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

$rule = ['action' => 'pass', 'source' => 'any', 'destination' => 'any', 'family' => 'inet46', 'protocol' => 'tcp', 'destination_port' => 443];
$parsed = PolicyRule::fromRecord($rule, 1);
dsCheck($parsed->isDual() && $parsed->record() === $rule, 'A dual-stack rule keeps its stored family.');
dsCheck(array_map(static fn(PolicyRule $half): string => $half->family->value, $parsed->expand()) === ['inet', 'inet6'], 'It expands to one rule per family.');
dsCheck(!PolicyRule::fromRecord(['family' => 'inet'] + $rule, 1)->isDual(), 'An ordinary rule is not dual.');

$out = (new PolicyPreview())->render([$rule], 'em0');
dsCheck(str_contains($out, 'pass in quick on em0 inet proto tcp from any to any port 443') && str_contains($out, 'pass in quick on em0 inet6 proto tcp from any to any port 443'),
	"Both families are compiled:\n$out");
$icmp = (new PolicyPreview())->render([['action' => 'pass', 'source' => 'any', 'destination' => 'any', 'family' => 'inet46', 'protocol' => 'icmp']], 'em0');
dsCheck(str_contains($icmp, 'inet proto icmp') && str_contains($icmp, 'inet6 proto ipv6-icmp'), 'ICMP becomes ICMPv6 for the IPv6 half.');
dsCheck(count(PolicyPreview::parseRules([$rule, $rule])) === 4, 'Each dual rule is two compiled rules.');

$many = array_fill(0, intdiv(PolicyPreview::MAX_RULES, 2) + 1, ['action' => 'block', 'source' => 'any', 'destination' => 'any', 'family' => 'inet46']);
dsCheck(substr_count((new PolicyPreview())->render($many, 'em0'), 'block drop in quick on em0') === 2 * count($many),
	'The rule limit counts the operator records, independently of family expansion.');

foreach ([['source' => '192.0.2.1'], ['destination' => '2001:db8::1'], ['source' => 'clients:pppoe'], ['nat64' => 'auto'], ['traffic' => 'local-in'],
	['traffic' => 'broadcast-in'], ['gateway' => 'WAN_GW', 'gateway_unavailable' => 'default']] as $bad) {
	try {
		PolicyRule::fromRecord(array_replace($rule, $bad), 1);
		throw new RuntimeException('Accepted a family specific dual-stack rule: ' . json_encode($bad));
	} catch (InvalidArgumentException) {
	}
}
$alias = PolicyRule::fromRecord(array_replace($rule, ['source' => '@lan_hosts']), 1);
dsCheck($alias->isDual(), 'An alias is valid for both families.');
// Import: a 1.2 IPv4+IPv6 rule stays one rule.
$full = (string)file_get_contents(__DIR__ . '/fixtures/legacy-1.2/firewall-config.xml');
$dual = static fn(string $descr, string $destination): string => "<rule><type>pass</type><interface>lan</interface><ipprotocol>inet46</ipprotocol><protocol>tcp</protocol>"
	. "<source><any/></source>$destination<descr>$descr</descr></rule>";
try {
	$result = ConfigurationImporter12::import(str_replace('<filter>', '<filter>' . $dual('dual one', '<destination><any/></destination>'), $full));
} catch (\FreeSense\Config\Import\ImportRefused $refused) {
	throw new RuntimeException(json_encode($refused->report["unsupported"]));
}
$rules = StoredPolicy::fromDocument(ConfigurationDocument::parse($result['xml']))['rules'];
$families = array_column(array_filter($rules, static fn(array $rule): bool => str_starts_with((string)($rule['description'] ?? ''), 'dual')), 'family', 'description');
dsCheck(($families['dual one'] ?? null) === 'inet46', 'The IPv4+IPv6 rule is imported as one rule: ' . json_encode($families));
echo "DualStackRuleTest: ok\n";
