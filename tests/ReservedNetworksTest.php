<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Automatic\ReservedNetworks;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Installer\FirstBootSettings;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/fixtures/HostDefaultLines.php';

function reservedCheck(bool $condition, string $message): void {
	if (!$condition) {
		throw new RuntimeException($message);
	}
}
function reservedDoc(string $wan, string $lan = '', string $extra = ''): ConfigurationDocument|DOMDocument {
	return ConfigurationDocument::parse('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet>' . $lan
		. '</lan><wan><enable/><if>em1</if><ipaddr>dhcp</ipaddr><upstream4>dhcp</upstream4>' . $wan . '</wan></interfaces>' . $extra . '</freesense>');
}

// Nothing is set: no rules, and the compiled policy is exactly what it was before the option existed.
$plain = reservedDoc('');
reservedCheck(ReservedNetworks::fromDocument($plain) === null, 'An interface without the option has no reserved networks.');
$base = SavedCandidate::fromDocument($plain);
reservedCheck(!isset($base->input()['reserved_networks']) && !str_contains($base->text, 'blockpriv'), 'No option, no journal key and no rule.');

// Golden text: quick, logged, one rule per pinned network, between the permits and the user rules.
$wan = reservedDoc('<blockpriv></blockpriv><blockbogons></blockbogons>');
$golden = <<<'PF'
block drop in log quick on em1 from 10.0.0.0/8 to any label "fs20_blockpriv_em1"
block drop in log quick on em1 from 127.0.0.0/8 to any label "fs20_blockpriv_em1"
block drop in log quick on em1 from 172.16.0.0/12 to any label "fs20_blockpriv_em1"
block drop in log quick on em1 from 192.168.0.0/16 to any label "fs20_blockpriv_em1"
block drop in log quick on em1 from fc00::/7 to any label "fs20_blockpriv_em1"

PF;
$golden = str_replace("", '', $golden); // the checkout may use CRLF line endings
$reserved = ReservedNetworks::fromDocument($wan);
reservedCheck($reserved !== null && $reserved->render() === $golden, 'Golden reserved network rules.');
$candidate = SavedCandidate::fromDocument($wan);
reservedCheck($candidate->text === SavedCandidate::fromDocument($wan)->text, 'Policy generation is deterministic.');
reservedCheck(str_contains(withoutHostDefaults($candidate->text), "pass quick on lo0 all\n" . $golden), 'The blocks follow the loopback permit directly.');
reservedCheck($candidate->input()['reserved_networks'] === ['private' => ['em1'], 'log' => true], 'The confirmed input records devices and logging.');

// A rule list: the blocks stay ahead of every user rule.
$rule = '<firewall><rule id="' . str_repeat('a', 32) . '" enabled="true" action="pass" source="any" destination="any"/></firewall>';
$ruled = SavedCandidate::fromDocument(reservedDoc('<blockpriv/>', '', $rule))->text;
reservedCheck(strpos($ruled, 'from 10.0.0.0/8') < strpos($ruled, 'pass in quick on em0'), 'Reserved blocks precede user rules.');

// Logging follows the pinned setting; both interfaces are listed once, in device order.
$quiet = ReservedNetworks::fromDocument(reservedDoc('<blockpriv/>', '<blockpriv/>', '<syslog><nologprivatenets/></syslog>'));
reservedCheck($quiet->input === ['private' => ['em0', 'em1'], 'log' => false]
	&& str_starts_with($quiet->render(), 'block drop in quick on em0 from 10.0.0.0/8'), 'Quiet blocks on both interfaces.');

// A disabled interface is not blocked; the option alone does not enable anything.
$off = ConfigurationDocument::parse('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if></lan><wan><if>em1</if><disabled/><blockpriv/></wan></interfaces></freesense>');
reservedCheck(ReservedNetworks::fromDocument($off) === null, 'A disabled interface has no reserved networks.');

// Journal replay re-creates the same text, and refuses malformed input.
$replay = SavedCandidate::fromInput($candidate->ruleRevision, $candidate->natRevision, $candidate->input());
reservedCheck($replay->text === $candidate->text && $replay->input() === $candidate->input(), 'Journal replay.');
foreach ([[], null, ['private' => [], 'log' => true], ['private' => ['em1'], 'log' => 1], ['private' => ['em1', 'em0'], 'log' => true],
	['private' => ['em1', 'em1'], 'log' => true], ['private' => ['bad device'], 'log' => true], ['private' => ['em1'], 'log' => true, 'x' => 1]] as $invalid) {
	try {
		ReservedNetworks::fromInput($invalid);
		throw new LogicException('Invalid reserved input accepted.');
	} catch (InvalidArgumentException) {
	}
}
// A confirmed interface that is gone from the configuration blocks a replay on the changed assignments.
try {
	$candidate->requireAssignments(reservedDoc('', ''));
	$reserved->requireAssignments(ConfigurationDocument::parse('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if></lan></interfaces></freesense>'));
	throw new LogicException('A removed interface was accepted.');
} catch (DomainException) {
}
$reserved->requireAssignments($wan);

// Import: a 1.2 interface record keeps its elements and compiles the same way (the element may carry text such as "yes").
$imported = ConfigurationDocument::parse(
	'<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
	. '<wan><enable/><if>em1</if><ipaddr>dhcp</ipaddr><blockpriv>yes</blockpriv></wan></interfaces></freesense>');
reservedCheck(ReservedNetworks::fromDocument($imported)?->render() === $golden, 'An imported option with text compiles.');

// The 1.2 factory configuration goes through the real importer: the WAN keeps its option, and the LAN stays unblocked.
$factory = file_get_contents(__DIR__ . '/fixtures/legacy-1.2/default-config.xml');
$converted = ConfigurationDocument::parse(ConfigurationImporter12::import($factory)['xml']);
reservedCheck((new DOMXPath($converted))->evaluate('count(/freesense/interfaces/wan/blockbogons)') === 1.0 && ReservedNetworks::fromDocument($converted) === null,
	'The importer keeps blockbogons; without blockpriv nothing is compiled.');
$withPriv = ConfigurationDocument::parse(preg_replace('~<blockbogons(?:/>|></blockbogons>)~', '<blockbogons/><blockpriv/>', ConfigurationImporter12::import($factory)['xml']));
reservedCheck(ReservedNetworks::fromDocument($withPriv)?->input['private'] === ['em0'], 'An imported WAN with blockpriv compiles its rules.');

// A fresh installation: the pinned wizard checks both options for the WAN.
$settings = FirstBootSettings::fromArray(['version' => 1, 'wan' => ['device' => 'em0'], 'lan' => ['device' => 'em1', 'address' => '192.168.1.1', 'prefix' => 24]]);
$first = ConfigurationDocument::parse($settings->apply(ConfigurationStore::INITIAL_XML));
$path = new DOMXPath($first);
reservedCheck($path->evaluate('count(/freesense/interfaces/wan/blockpriv)') === 1.0 && $path->evaluate('count(/freesense/interfaces/wan/blockbogons)') === 1.0
	&& $path->evaluate('count(/freesense/interfaces/lan/blockpriv)') === 0.0, 'First boot sets both WAN options, not the LAN.');
echo "ReservedNetworksTest passed\n";
