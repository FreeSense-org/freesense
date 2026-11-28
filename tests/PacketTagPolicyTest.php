<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Firewall\PacketTagPolicy;
use FreeSense\Firewall\PolicyRule;
use FreeSense\Firewall\Nat\PortForwards;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Network\Interfaces\WanLease;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function tagCheck(bool $ok, string $why): void {
	if (!$ok) { throw new RuntimeException($why); }
}
$base = ['action'=>'pass', 'source'=>'any', 'destination'=>'any'];
foreach (['Tier_A', 'tier_a', str_repeat('X',31), '4_LAN'] as $name) {
	tagCheck(PolicyRule::fromRecord($base + ['tag'=>$name], 1)->record()['tag'] === $name, 'Tag case or spelling changed.');
}
foreach ([['tag'=>''], ['tag'=>str_repeat('X',32)], ['tag'=>'2457'], ['tagged'=>'_'], ['tag'=>'port'], ['tagged'=>'pass'],
	['tag'=>'FS_LAN_PASS'], ['tagged'=>'fs_t_none'], ['nottagged'=>true], ['tagged'=>'Traffic', 'nottagged'=>null]] as $invalid) {
	try {
		PolicyRule::fromRecord($base + $invalid, 1);
		throw new LogicException('Invalid operator tag accepted: ' . json_encode($invalid, JSON_THROW_ON_ERROR));
	} catch (InvalidArgumentException) {}
}
$xml = '<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
	. '<wan><enable/><if>em1</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet></wan></interfaces><firewall/></freesense>';
$doc = ConfigurationDocument::parse($xml);
$set = ['action'=>'match', 'traffic'=>'floating', 'direction'=>'in', 'tag'=>'Traffic'];
$permit = $base + ['tagged'=>'Traffic', 'tag'=>'Allowed'];
$out = ['action'=>'block','traffic'=>'floating','direction'=>'out','quick'=>'true','tagged'=>'Allowed','nottagged'=>'true'];
foreach ([$set, $out, $permit] as $i=>$row) {
	$rule = $doc->getElementsByTagName('firewall')->item(0)->appendChild($doc->createElement('rule'));
	foreach ($row + $base + ['id'=>str_repeat((string)($i+1),32), 'enabled'=>'true'] as $key=>$value) {
		$rule->setAttribute($key,$value);
	}
}
PortForwards::replace($doc, PortForwards::draft($doc)['revision'], [['id'=>str_repeat('a',32), 'enabled'=>true, 'protocol'=>'tcp',
	'public_port'=>11000, 'target'=>'192.0.2.2', 'target_port'=>4000]]);
$policy = SavedCandidate::fromDocument($doc);
$replay = SavedCandidate::fromInput($policy->ruleRevision,$policy->natRevision,$policy->input());
tagCheck($policy->text === $replay->text && str_contains($policy->text, 'tag "Traffic" tagged "FS_T_NONE"')
	&& str_contains($policy->text, 'tagged "Allowed"') && str_contains($policy->text, 'no binat inet6'), 'Typed rule/journal roundtrip failed.');
tagCheck(!preg_match('/^pass out[^\n]* tagged "Allowed"/m', $policy->text), 'Public classification was treated as forwarding permission.');
tagCheck(substr_count($policy->text, 'no binat ') === $policy->tagGuards, 'Closed transaction did not bind its complete translation stream.');
$marker = PolicyRule::fromRecord($set + $base,1);
$program = PacketTagPolicy::forRules([$marker],['FS_WAN_RDR_fixture']);
$variants = $program->variants($marker);
tagCheck($variants[0] === ' tagged "Traffic"' && in_array(' tag "Traffic" tagged "FS_T_NONE"', $variants,true),
	'Logical self-transitions must precede rewrites to avoid double evaluation.');
tagCheck(!in_array(' tag "Traffic" tagged "FS_WAN_RDR_fixture"', $variants,true), 'A floating mark erased redirect provenance.');
$dhcp = ConfigurationDocument::parse(str_replace('<ipaddr>198.51.100.1</ipaddr><subnet>24</subnet>',
	'<ipaddr>dhcp</ipaddr><upstream4>dhcp</upstream4>', str_replace('<firewall/>', '<firewall><rule id="' . str_repeat('1',32)
	. '" enabled="true" action="pass" interface="wan" source="any" destination="any" tag="WanBlue"/></firewall>', $xml)));
$when = gmdate('w Y/m/d H:i:s', 4102444800);
$lease = WanLease::observation("lease {\n  interface \"em1\";\n  fixed-address 198.51.100.10;\n  option subnet-mask 255.255.255.0;\n"
	. "  option routers 198.51.100.1;\n  expire $when;\n}\n", 'em1', '198.51.100.10', 24, '198.51.100.1', 0);
$open = SavedCandidate::fromDocument($dhcp, lease:$lease);
$closed = $open->closedLeasePolicy();
tagCheck($open->leaseLabel !== null && str_contains($open->text, 'reply-to (em1 198.51.100.1)') && str_contains($open->text, 'tag "WanBlue" tagged "FS_T_')
	&& str_contains($open->text, 'label "' . $open->leaseLabel . '"') && !str_contains($closed->text, 'pass out quick inet all')
	&& str_contains($closed->text, 'port 68 to any port 67')
	&& str_contains($closed->text, 'label "closed_' . $open->leaseLabel . '"'), 'A user mark must preserve selective DHCP state ownership and withdrawal.');
echo "Policy tag syntax, case, inversion, mark-only separation, canonical replay and protected redirection passed.\n";
