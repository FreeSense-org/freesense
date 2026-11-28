<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Firewall\Nat\PortForwards;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Network\Interfaces\InterfaceBinding;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/fixtures/HostDefaultLines.php';

function confirmForward(bool $ok, string $reason): void {
	if (!$ok) {
		throw new RuntimeException($reason);
	}
}

function refusesForward(callable $operation, string $reason): void {
	try {
		$operation();
	} catch (InvalidArgumentException | DomainException) {
		return;
	}
	throw new RuntimeException($reason);
}

$doc = ConfigurationDocument::parse('<freesense format="2.0"><interfaces>'
	. '<lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
	. '<wan><enable/><if>em1</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet></wan>'
	. '</interfaces><nat><outbound><mode>automatic</mode></outbound></nat></freesense>');
$row = ['id' => str_repeat('a', 32), 'enabled' => true, 'protocol' => 'tcp/udp', 'public_port' => 7000,
	'public_port_end' => 7002, 'target' => '192.0.2.20', 'target_port' => 8000];
$second = array_replace($row, ['id' => str_repeat('b', 32), 'protocol' => 'udp', 'public_port' => 9000, 'public_port_end' => 9000]);
$disabled = array_replace($row, ['id' => str_repeat('c', 32), 'enabled' => false, 'public_port' => 2000, 'public_port_end' => 2000]);
$base = SavedCandidate::fromDocument($doc);
$edit = PortForwards::replace($doc, PortForwards::draft($doc)['revision'], [$row, $second, $disabled]);
$candidate = SavedCandidate::fromDocument($doc);
$saved = $candidate->input();
// The text digest was recomputed when the compiled policy gained its loopback pass (earlier prototype, no installed base).
// The automatic host rules (HostDefaults) came later; the digests cover the rest of the policy and its input.
confirmForward(hash('sha256', withoutHostDefaults($candidate->text)) === '4bb278977323ff017c1fe568470b637fd850c67c27131b733d97c835f4aea837'
	&& hash('sha256', json_encode(array_diff_key($saved, ['host_defaults' => true]),
		JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES)) === '0c4c38afbf2ceef4f3685297423dbad76c35fda1d74f1ebf6e34d083ba40533a',
	'Previously reviewed unrestricted forwards must retain their exact PF and closed candidate bytes.');
$policy = $candidate->forwards;
$restore = fn (array $input): SavedCandidate => SavedCandidate::fromInput($candidate->ruleRevision, $candidate->natRevision, $input);
confirmForward(count($saved['forwards']['entries']) === 2 && $restore($saved)->text === $candidate->text
	&& $restore($base->input())->text === $base->text, 'Independent replay must preserve prior and current PF text.');
confirmForward(substr_count($policy->redirects, "rdr on em1 ") === 3 && substr_count($policy->passes, "pass ") === 6
	&& withoutHostDefaults($candidate->text) === $candidate->translation->render() . $policy->redirects . "block drop all\npass quick on lo0 all\n" . $policy->passes,
	'Expected ordered source translation, three redirects and six linked passes.');
preg_match_all('/ tag (FS_WAN_RDR_[0-9a-f]+) -> /', $policy->redirects, $tags);
confirmForward(count(array_unique($tags[1])) === 2 && $tags[1][0] === $tags[1][1]
	&& str_contains($policy->redirects, 'port 7000:7002 tag ' . $tags[1][0] . ' -> 192.0.2.20 port 8000:8002')
	&& substr_count($policy->passes, 'port 8000:8002 tagged ' . $tags[1][0]) === 4
	&& !str_contains($candidate->text, 'port 2000'), 'Each mapping needs its own scoped tag on both filter legs.');

$lan = InterfaceBinding::forRole($doc, 'lan');
$wan = InterfaceBinding::forRole($doc, 'wan');
$policy->requireAssignments($lan, $wan);
$devices = ['em0' => ['flags' => ['UP'], 'inet' => [['address' => '192.0.2.1', 'prefix' => 24]]],
	'em1' => ['flags' => ['UP'], 'inet' => [['address' => '198.51.100.1', 'prefix' => 24]]]];
$policy->requireDevices($devices);
foreach ([
	array_replace_recursive($devices, ['em1' => ['inet' => [['prefix' => 25]]]]),
	array_replace_recursive($devices, ['em0' => ['inet' => [['address' => '192.0.2.2']]]]),
	array_replace($devices, ['em0' => ['flags' => [], 'inet' => $devices['em0']['inet']]]),
	$devices + ['em2' => ['inet' => [['address' => '192.0.2.20', 'prefix' => 32]]]],
] as $wrong) {
	refusesForward(fn () => $policy->requireDevices($wrong), 'Live binding mismatch or firewall-owned target was accepted.');
}
$input = $saved['forwards'];
foreach ([null, [], $input + ['extra' => 1], array_replace($input, ['entries' => []]),
	array_replace($input, ['entries' => [$disabled]]), array_replace($input, ['wan_device' => 'lo0']),
	array_replace($input, ['wan_device' => 'em0']), array_replace($input, ['lan_cidr' => 'DHCP']),
	array_replace($input, ['lan_cidr' => '192.0.2.0/24']), array_replace($input, ['wan_cidr' => '192.0.2.3/27']),
	array_replace($input, ['entries' => [array_replace($row, ['target' => '192.0.2.1'])]])] as $wrong) {
	refusesForward(fn () => $restore(array_replace($saved, ['forwards' => $wrong])), 'Invalid closed forward input was accepted.');
}
foreach ([['lan' => 'em2'], ['dhcp' => 'em1'], ['nat' => ['device' => 'em2', 'network' => '192.0.2.0/24']],
	['nat' => ['device' => 'em1', 'network' => '192.0.0.0/16']]] as $wrong) {
	refusesForward(fn () => $restore(array_replace($saved, $wrong)), 'Contradictory policy bindings were accepted.');
}
PortForwards::replace($doc, $edit['revision'], [$disabled]);
confirmForward(SavedCandidate::fromDocument($doc)->text === $base->text && $restore($saved)->text === $candidate->text,
	'Disabling all mappings must retire every linked pass and preserve the prior generation for rollback.');
$path = new DOMXPath($doc);
$path->query('/freesense/interfaces/lan/ipaddr')->item(0)->textContent = '192.0.2.2';
refusesForward(fn () => $policy->requireAssignments(InterfaceBinding::forRole($doc, 'lan'), $wan), 'Saved binding drift must stop routing.');
PortForwards::replace($doc, PortForwards::draft($doc)['revision'], [$row, $second]);
confirmForward(SavedCandidate::fromDocument($doc)->text !== $candidate->text, 'Binding drift must invalidate the reviewed PF digest.');
echo "Verified linked redirects and filter pairs, static link ownership, closed replay and pre-forward compatibility.\n";
