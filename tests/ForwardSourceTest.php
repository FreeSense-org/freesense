<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Firewall\Nat\PortForward;
use FreeSense\Firewall\Nat\PortForwards;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Http\FormConditions;
use FreeSense\Http\Firewall\PortForwardForm;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function demandSource(bool $condition, string $reason): void {
	if (!$condition) {
		throw new RuntimeException($reason);
	}
}
function rejectSource(Closure $operation, string $field): void {
	try {
		$operation();
	} catch (InvalidField $error) {
		demandSource($error->field === $field, 'Expected a field-specific source validation error.');
		return;
	}
	throw new RuntimeException('An invalid or ambiguous source selector was accepted.');
}

$doc = ConfigurationDocument::parse('<freesense format="2.0"><interfaces>'
	. '<lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
	. '<wan><enable/><if>em1</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet></wan></interfaces></freesense>');
$base = ['id' => str_repeat('a', 32), 'enabled' => true, 'protocol' => 'tcp/udp', 'public_port' => 21440,
	'public_port_end' => 21442, 'target' => '192.0.2.20', 'target_port' => 31440];
$a = $base + ['source' => '203.0.113.128/25', 'source_port' => 41000, 'source_port_end' => 41007];
$b = array_replace($a, ['id' => str_repeat('b', 32), 'target' => '192.0.2.21']);
foreach ([['source', '::1'], ['source', '203.0.113.10/25'], ['source', '203.0.113.2 tag other'],
	['source', '@Clients field'], ['source', null], ['source_port', 0], ['source_port', '41000'], ['source_port_end', 41008.0],
	['source_port_end', 40999], ['source_port_end', 65536]] as [$field, $value]) {
	rejectSource(fn () => PortForward::fromFields(array_replace($a, [$field => $value])), $field);
}
rejectSource(fn () => PortForward::fromFields($base + ['source_port_end' => 41000]), 'source_port');
$host = PortForward::fromFields($base + ['source' => '203.0.113.129/32', 'source_port' => 1, 'source_port_end' => 1]);
demandSource($host->fields() === $base + ['source' => '203.0.113.129', 'source_port' => 1]
	&& $host->sourceSelector() === '203.0.113.129 port 1', 'Equivalent host and port forms must normalize.');
demandSource(PortForward::fromFields($base + ['source' => '0.0.0.0/0'])->fields() === $base
	&& PortForward::fromFields($base + ['source_port' => 65535])->sourceSelector() === 'any port 65535',
	'Unrestricted address and port-only selectors must retain their meaning.');
$draft = PortForwards::draft($doc);
foreach (['203.0.113.128/25', '203.0.113.0/24', '203.0.113.192/26', '203.0.113.255', '0.0.0.0/0'] as $source) {
	foreach ([[$a, array_replace($b, ['source' => $source, 'source_port' => 41007])],
		[array_replace($b, ['enabled' => false, 'source' => $source, 'source_port' => 41007]), $a]] as $rows) {
		rejectSource(fn () => PortForwards::replace($doc, $draft['revision'], $rows), 'public_port');
	}
}
rejectSource(fn () => PortForwards::replace($doc, $draft['revision'], [$a, array_replace($base, ['id' => $b['id']])]), 'public_port');
demandSource(PortForwards::draft($doc) === $draft, 'Rejected overlap modified the saved draft.');
foreach ([['source' => '203.0.113.0/25'], ['source' => '203.0.113.127'], ['source_port' => 41008, 'source_port_end' => 41009],
	['source_port' => 40999, 'source_port_end' => 40999], ['public_port' => 21443, 'public_port_end' => 21443]] as $disjoint) {
	demandSource(count(PortForwards::validateRows([$a, array_replace($b, $disjoint)], '192.0.2.1/24')) === 2,
		'Disjoint source/public selectors must be usable together.');
}
$save = PortForwards::replace($doc, $draft['revision'], [$a, array_replace($b, ['source' => '203.0.113.0/25'])]);
$roundTrip = ConfigurationDocument::parse($doc->saveXML());
demandSource(PortForwards::draft($roundTrip) === $save && $save['revision'] !== $draft['revision'], 'XML lost source selections.');
$policy = SavedCandidate::fromDocument($roundTrip);
$replay = SavedCandidate::fromInput($policy->ruleRevision, $policy->natRevision, $policy->input());
demandSource($replay->text === $policy->text, 'Closed candidate replay changed the scoped redirect.');
foreach (['tcp', 'udp'] as $protocol) {
	foreach ([['128', '20'], ['0', '21']] as [$network, $host]) {
		$selector = "inet proto $protocol from 203.0.113.$network/25 port 41000:41007 to ";
		demandSource(str_contains($policy->text, "rdr on em1 {$selector}198.51.100.1 port 21440:21442")
			&& str_contains($policy->text, "pass in quick on em1 {$selector}192.0.2.$host port 31440:31442 tagged ")
			&& str_contains($policy->text, "pass out quick on em0 {$selector}192.0.2.$host port 31440:31442 tagged "),
			'The redirect and its linked filter legs must enforce the same client and source ports.');
	}
}
$schema = PortForwardForm::Edit->schema();
$checks = FormConditions::register($schema['checks'], $schema['fields']);
demandSource(isset(FormConditions::errors($checks, ['source_port_end' => 7])['source_port'])
	&& isset(FormConditions::errors($checks, ['source_port' => 9, 'source_port_end' => 7])['source_port_end']),
	'The central form validator must reject reversed or missing source-port starts.');
echo "Verified source address and port restrictions, ambiguous and disjoint public reservations, XML, replay, AJAX schema and all linked PF clauses.\n";
