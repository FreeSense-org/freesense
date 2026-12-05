<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Dhcp\ScopeSettings;
use FreeSense\Dhcp\ServerConfig;
use FreeSense\Dhcp\StaticMapping;
use FreeSense\Dhcp\StaticMappings;
use FreeSense\Http\FormConditions;
use FreeSense\Http\Dhcp\StaticMappingForm;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
function mappingsCheck(bool $ok, string $message): void { if (!$ok) { throw new RuntimeException($message); } }
function mapReject(callable $operation, string $name): void {
	try { $operation(); } catch (InvalidField $error) {
		mappingsCheck($error->field === $name, "Unexpected field $error->field in place of $name.");
		return;
	}
	throw new LogicException('An invalid mapping was accepted.');
}
$doc = ConfigurationDocument::parse('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
	. '<opt1><enable/><if>em1</if><ipaddr>192.0.2.5</ipaddr><subnet>32</subnet></opt1></interfaces><dhcpd><lan><enable/>'
	. '<range><from>192.0.2.10</from><to>192.0.2.20</to></range><gateway>192.0.2.2</gateway><dnsserver>192.0.2.53</dnsserver></lan></dhcpd></freesense>');
$before = StaticMappings::snapshot($doc,'lan');
$mac = ['mac'=>'02-00-00-00-FF-00', 'clientId'=>'Guest 01', 'address'=>'192.0.2.100', 'hostname'=>'Print-Lab', 'description'=>'Printer <floor 2>'];
$first = StaticMappings::change($doc,'lan',$before['revision'],null,$mac);
$two = StaticMappings::change($doc,'lan',$first['revision'],null,['clientId'=>'0x014561','address'=>'192.0.2.101']);
$three = StaticMappings::change($doc,'lan',$two['revision'],null,['mac'=>'02:00:00:00:00:03']);
$draft = StaticMappings::snapshot($doc,'lan');
mappingsCheck(count($draft['mappings'])===3 && $draft['mappings'][0]['clientId']==='47:75:65:73:74:20:30:31'
	&& $draft['mappings'][0]['mac']==='02:00:00:00:ff:00' && $draft['mappings'][0]['hostname']==='print-lab', 'Canonical presentation failed.');
foreach (['192.0.2.0','192.0.2.1','192.0.2.2','192.0.2.5','192.0.2.10','192.0.2.20','192.0.2.53','192.0.2.100','192.0.2.255','198.51.100.8'] as $ip) {
	mapReject(fn()=>StaticMappings::change($doc,'lan',$three['revision'],null,['mac'=>'02:00:00:00:00:04','address'=>$ip]), 'address');
}
foreach ([[[], 'mac'],[['mac'=>'01:00:00:00:00:01'],'mac'],[['mac'=>'00:00:00:00:00:00'],'mac'],[['mac'=>null],'mac'],
	[['clientId'=>'0x01'],'clientId'],[['clientId'=>'gg:35'],'clientId'],[['clientId'=>str_repeat('x',256)],'clientId'],
	[['mac'=>$mac['mac']],'mac'],[['clientId'=>'01:45:61'],'clientId'],[['mac'=>'02:00:00:00:00:04','hostname'=>'bad.test'],'hostname']] as [$fields,$name]) {
	mapReject(fn()=>StaticMappings::change($doc,'lan',$three['revision'],null,$fields),$name);
}
$checks=StaticMappingForm::checks($doc,'lan');
mappingsCheck(isset(FormConditions::errors($checks,['revision'=>$three['revision'],'mac'=>$mac['mac'],'address'=>'192.0.2.19'])['address']),
	'Client descriptor must carry the same pool exclusion.');
$dhcp = json_decode(ServerConfig::fromSaved($doc)->render('/var/db/freesense-dhcp4/leases.csv'),true,flags:JSON_THROW_ON_ERROR)['Dhcp4'];
$rows = $dhcp['subnet4'][0]['reservations'];
mappingsCheck($rows[0]===['hw-address'=>'02:00:00:00:ff:00','ip-address'=>'192.0.2.100','hostname'=>'print-lab',
		'user-context'=>['description'=>'Printer <floor 2>']]
	&& $rows[1]['client-id']==='01:45:61' && $rows[2]===['hw-address'=>'02:00:00:00:00:03'], 'Kea must match MAC first, carry the description for the lease page and omit administrative fields.');
$settings = ScopeSettings::draft($doc,'lan');
ScopeSettings::replace($doc,'lan',$settings);
mappingsCheck($draft===StaticMappings::snapshot($doc,'lan'), 'No-op pool save lost reservations or changed the revision.');
$disabled = ScopeSettings::replace($doc,'lan',['revision'=>$settings['revision'],'enabled'=>false]);
mappingsCheck(ServerConfig::fromSaved($doc) === null && StaticMappings::snapshot($doc,'lan')['mappings']===$draft['mappings'],'Disable discarded mappings.');
$last = StaticMappings::change($doc,'lan',$disabled['revision'],$first['id'],['mac'=>$mac['mac'],'address'=>'192.0.2.102']);
try { StaticMappings::change($doc,'lan',$disabled['revision'],$first['id'],null); throw new LogicException('Stale revision accepted.'); } catch (DomainException) {}
$deleted = StaticMappings::change($doc,'lan',$last['revision'],$three['id'],null);
mappingsCheck(array_column(StaticMappings::snapshot($doc,'lan')['mappings'],'id')===[$first['id'],$two['id']], 'Edit or delete changed unrelated records.');
mappingsCheck(strlen(StaticMapping::clientId('0x'.str_repeat('41',255)))===764, 'Expected full DHCP option 61 wire limit.');
echo "DHCP reservation identity, address exclusions, revision, retention, mapping privileges and Kea projection passed.\n";
