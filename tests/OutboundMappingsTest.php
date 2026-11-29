<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Firewall\Aliases\AliasCatalog;
use FreeSense\Firewall\Nat\OutboundMappings;
use FreeSense\Firewall\Nat\OutboundNat;
use FreeSense\Firewall\Activation\SavedCandidate;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
function demand(bool $ok, string $why): void { if (!$ok) throw new RuntimeException($why); }
function refused(Closure $change): void {
	try { $change(); } catch (InvalidArgumentException | DomainException) { return; }
	throw new RuntimeException('Invalid outbound settings were accepted.');
}
$doc = ConfigurationDocument::parse('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
	. '<wan><enable/><if>em1</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet></wan></interfaces></freesense>');
$set = static fn(AliasCatalog $kind, string $name, array $members): array => $kind->put($doc, $kind->draft($doc)['revision'], $name, $members);
$set(AliasCatalog::Addresses, 'Clients', ['192.0.2.3', '2001:db8::3']);
$set(AliasCatalog::Ports, 'PortsLeaf', ['1200:1205', '2000']);
$set(AliasCatalog::Ports, 'OutPorts', ['@PortsLeaf']);
$one = ['id' => str_repeat('a',32), 'enabled' => true, 'action' => 'no_nat', 'protocol' => 'tcp/udp', 'source' => '@Clients',
	'destination' => 'any', 'destination_port_alias' => 'OutPorts', 'description' => 'Exempt A & B'];
$two = ['id' => str_repeat('b',32), 'enabled' => true, 'action' => 'nat', 'protocol' => 'udp', 'source' => '192.0.2.0/24',
	'destination' => '198.51.100.2', 'source_port' => 512, 'source_port_end' => 1023, 'static_port' => true];
$rows = [$one,$two];
$save = static fn(string $mode,array $rules): array => OutboundMappings::save($doc, OutboundMappings::draft($doc)['revision'], $mode, $rules);
$save('disabled',$rows);
$off = SavedCandidate::fromDocument($doc);
demand($off->translation === null && !$off->tables && str_contains($doc->saveXML(), 'A &amp; B'), 'Disabled mode emitted mappings or damaged a description.');
$save('automatic',$rows);
$auto = SavedCandidate::fromDocument($doc);
demand($auto->input()['nat'] === ['device'=>'em1','network'=>'192.0.2.0/24'] && !$auto->tables, 'Automatic mode changed its established candidate format.');
$rule = $auto->translation->render();
$save('hybrid',$rows);
$hybrid = SavedCandidate::fromDocument($doc);
demand(str_ends_with($hybrid->translation->render(), $rule) && substr_count($hybrid->translation->render(), 'no nat on em1') === 4
	&& str_contains($hybrid->translation->render(), 'port 512:1023 to 198.51.100.2 -> (em1) static-port'), 'Hybrid ordering or port options are incorrect.');
$before = OutboundMappings::draft($doc);
$save('manual',$rows);
$manual = SavedCandidate::fromDocument($doc);
demand($hybrid->translation->render() === $manual->translation->render() . $rule, 'Manual mode unexpectedly appended automatic NAT.');
refused(fn()=>OutboundMappings::save($doc,$before['revision'],'disabled',[]));
foreach ([['protocol'=>'icmp'], ['static_port'=>true], ['source'=>'::1'], ['destination'=>'192.0.2.7/24'],
	['destination_port'=>1234], ['target'=>'198.51.100.37'], ['destination_port_alias'=>'Missing']] as $bad) {
	refused(fn()=>$save('manual',[array_replace($one,$bad)]));
}
refused(fn()=>$save('manual',[$one,$one]));
$beforeDns=OutboundMappings::draft($doc);
$set(AliasCatalog::Addresses,'Clients',['192.0.2.3','client.example']);
$afterDns=OutboundMappings::draft($doc);
demand($afterDns['mappings'] === $beforeDns['mappings'] && $afterDns['revision'] !== $beforeDns['revision'],
	'A hostname edit must change the alias-bound revision and preserve the ordered mappings.');
$set(AliasCatalog::Addresses,'Clients',['192.0.2.3','2001:db8::3']);
$changed = $set(AliasCatalog::Ports, 'PortsLeaf', ['6400']);
demand($manual->text !== SavedCandidate::fromDocument($doc)->text, 'A port alias edit did not change the resolved mapping.');
demand($manual->text === SavedCandidate::fromInput($manual->ruleRevision,$manual->natRevision,$manual->input())->text, 'Journal replay depended on an edited alias.');
$save('manual',[array_replace($one,['enabled'=>false]),$two]);
refused(fn()=>AliasCatalog::Ports->remove($doc,$changed['revision'],'OutPorts'));
$save('manual',[]);
demand(SavedCandidate::fromDocument($doc)->translation === null, 'Empty manual policy must not translate.');
$set(AliasCatalog::Ports, 'Scattered', ['5101']);
$square = array_replace($one, ['protocol'=>'udp', 'source_port_alias'=>'Scattered', 'destination_port_alias'=>'Scattered']);
$save('disabled', [$square]);
$oldXml = $doc->saveXML();
$many = array_map(static fn(int $n): string => (string)(5101 + 2 * $n), range(0, 127));
$set(AliasCatalog::Ports, 'Scattered', $many);
refused(fn()=>$save('disabled', [array_replace($square, ['family'=>'inet46'])]));
demand(OutboundMappings::draft($doc)['mappings'] == [$square], 'An oversized cartesian product was partially saved in disabled mode.');
$full = $save('manual', [$square]);
$candidate = SavedCandidate::fromDocument($doc);
demand(substr_count($candidate->translation->render(), "\n") === 16384, 'A mapping at the exact expansion ceiling was rejected.');
$doc->getElementsByTagName('wan')->item(0)->getElementsByTagName('if')->item(0)->textContent = 'em2';
refused(fn()=>OutboundMappings::save($doc,$full['revision'],'disabled',[]));
refused(fn()=>$candidate->requireAssignments($doc));
refused(fn()=>OutboundNat::fromInput(['device'=>'em1','network'=>'192.0.2.0/24','mode'=>'hybrid','mappings'=>[]]));
// The page read of a WAN without an IPv4 type: there is no automatic rule to show, and the read must still answer.
$v6only = ConfigurationDocument::parse('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
	. '<wan><enable/><if>em1</if></wan></interfaces></freesense>');
foreach (['automatic', 'hybrid'] as $mode) {
	OutboundMappings::save($v6only, OutboundMappings::draft($v6only)['revision'], $mode, []);
	$listed = \FreeSense\Http\Firewall\OutboundMappingForm::listing($v6only);
	demand($listed['mode'] === $mode && $listed['automatic_mapping'] === null, 'A WAN without IPv4 broke the outbound NAT read.');
}
echo "Four outbound modes, ordered exemptions, port preservation, shared aliases, stale edits and immutable replay verified.\n";
