<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Dhcp\ScopeSettings;
use FreeSense\Dhcp\ServerConfig;
use FreeSense\Dhcp\StaticMappings;
use FreeSense\Dns\DhcpRegistration;
use FreeSense\Dns\ResolverConfig;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';
function requireRegistration(bool $ok, string $message): void { if (!$ok) { throw new RuntimeException($message); } }
$doc = ConfigurationDocument::parse('<freesense format="2.0"><interfaces><lan><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet><enable/></lan></interfaces>'
	. '<dhcpd><lan><enable/><range><from>192.0.2.10</from><to>192.0.2.20</to></range></lan></dhcpd>'
	. '<unbound><enable/><hosts><host>explicit</host><domain>lab.example</domain><ip>192.0.2.100</ip></hosts>'
	. '<hosts><host>second</host><domain>lab.example</domain><ip>192.0.2.101</ip></hosts></unbound></freesense>');
$read = static fn(): string => ResolverConfig::fromDocument($doc, IfconfigFixture::snapshot(''))->render('/tmp/registration');
$state = static fn(): array => StaticMappings::snapshot($doc,'lan');
$save = static fn(array $values, ?string $id = null): array => StaticMappings::change($doc,'lan',$state()['revision'],$id,$values);
$policy = static fn(bool $enabled): array => DhcpRegistration::replace($doc,DhcpRegistration::global($doc)['revision'],$enabled);
$mapping = ['mac'=>'02:00:00:00:00:01','address'=>'192.0.2.100','hostname'=>'Printer'];
$id = $save($mapping)['id'];
$legacy = ['id'=>$id,'mac'=>$mapping['mac'],'clientId'=>null,'address'=>$mapping['address'],'hostname'=>'printer','description'=>null];
$draft = ScopeSettings::draft($doc,'lan');
$revision = $draft['revision'];
// Options and pools that are not set add nothing to the token.
$draft = array_diff_key($draft, ScopeSettings::defaults(\FreeSense\Dhcp\ScopeOptions::SCOPE) + ['revision'=>1, 'dnsRegistrationPolicy'=>1, 'pools'=>1]);
requireRegistration($revision===hash('sha256',json_encode([$draft,[$legacy]],JSON_THROW_ON_ERROR)), 'Existing mappings must retain their concurrency token.');
requireRegistration(!str_contains($read(),'printer.'), 'Default must be off.');
$keaBefore = ServerConfig::fromSaved($doc)->render('/var/db/freesense-dhcp4/leases.csv');
$old = DhcpRegistration::global($doc);
$policy(true);
requireRegistration(str_contains($read(),'printer.unknown.home.arpa. A 192.0.2.100'), 'System fallback absent.');
try { DhcpRegistration::replace($doc,$old['revision'],false); throw new LogicException('Stale global revision accepted.'); }
catch (DomainException) {}
$domain = $doc->documentElement->appendChild($doc->createElement('system'))->appendChild($doc->createElement('domain'));
$domain->textContent='system.example';
requireRegistration(str_contains($read(),'printer.system.example. A'), 'System domain absent.');
ScopeSettings::replace($doc,'lan',['registrationDomain'=>'LAN.example','registrationPolicy'=>'disable'] + ScopeSettings::draft($doc,'lan'));
requireRegistration(!str_contains($read(),'printer.'),'LAN override failed.');
$save($mapping+['registrationPolicy'=>'enable'],$id);
requireRegistration(str_contains($read(),'printer.lan.example. A'),'Inherited LAN name absent.');
$save($mapping+['registrationDomain'=>'MAP.example','registrationPolicy'=>'enable'],$id);
requireRegistration(str_contains($read(),'printer.map.example. A') && !str_contains($read(),'printer.lan.example.'),'Mapping domain did not replace LAN domain.');
requireRegistration(substr_count($read(),'local-data-ptr: "192.0.2.100 ')===1
	&& str_contains($read(),'local-data-ptr: "192.0.2.100 explicit.lab.example."'),'Manual PTR must remain canonical.');
$save(['mac'=>'02:00:00:00:00:02','address'=>'192.0.2.101','hostname'=>'explicit','registrationDomain'=>'lab.example','registrationPolicy'=>'enable']);
requireRegistration(str_contains($read(),'explicit.lab.example. A 192.0.2.101') && str_contains($read(),'explicit.lab.example. A 192.0.2.100'),
	'Distinct A values for a shared name were lost.');
// Only the system domain reaches clients (the 1.2 domain-name option); registration domains stay administrative.
$rendered = ServerConfig::fromSaved($doc)->render('/tmp/leases.csv');
requireRegistration(!str_contains($keaBefore,'registration') && !preg_match('/(lan|map|lab)\.example/', $rendered), 'Administrative DNS settings leaked into Kea records.');
requireRegistration(str_contains($read(),'local-data-ptr: "192.0.2.101 second.lab.example."'),'A shared forward name displaced the second explicit canonical PTR.');
$save(['mac'=>'02:00:00:00:00:03','hostname'=>'lease-only','registrationPolicy'=>'enable']);
requireRegistration(!str_contains($read(),'lease-only.'),'Dynamic client registered.');
ScopeSettings::replace($doc,'lan',['revision'=>ScopeSettings::draft($doc,'lan')['revision'],'enabled'=>false]);
requireRegistration(str_contains($read(),'printer.map.example. A'),'Registration should precede DHCP daemon startup.');
StaticMappings::change($doc,'lan',$state()['revision'],$id,null);
requireRegistration(!str_contains($read(),'printer.map.example.'),'Deleted registration survived.');
foreach ([false,true] as $global) foreach (DhcpRegistration::POLICIES as $lan) foreach (DhcpRegistration::POLICIES as $row) {
	$expected = match ($row==='default' ? $lan : $row) { 'enable'=>true,'disable'=>false,default=>$global };
	requireRegistration(DhcpRegistration::enabled($global,$lan,$row)===$expected,'Policy priority changed.');
}
try { DhcpRegistration::name(str_repeat('x',63),str_repeat(str_repeat('d',63).'.',3).'zone'); throw new LogicException('Overlong FQDN accepted.'); }
catch (InvalidField $error) { requireRegistration($error->field==='registrationDomain','Domain error belongs beside its control.'); }
echo "Early DNS registration policy, DNS naming, preserved revisions, canonical reverse records and withdrawal passed.\n";
