<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;

[$script,$source,$work,$device,$action] = $argv;
require "$source/usr/local/FreeSense/autoload.php";
$store = new ConfigurationStore("$work/settings");
$credential = "$work/operator.key";
$origin = 'http://127.0.0.1:18119';
if ($action === 'initialize') {
	$secret = rtrim(strtr(base64_encode(random_bytes(32)),'+/','-_'),'=');
	$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>'.$device.'</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces>'
		.'<system><domain>system.test</domain><user><name>lab</name><priv>page-system-restapi-keys</priv><priv>page-services-dhcpserver</priv>'
		.'<priv>page-services-dhcpserver-settings</priv><priv>page-services-dhcpserver-editstaticmapping</priv></user></system>'
		.'<restapi><enable/><apitoken><username>lab</username><id>000000000001</id><scopes>services.dhcp:write</scopes><hash>'
		.hash('sha256',$secret).'</hash></apitoken></restapi><unbound><enable/><active_interface>lo0,lan</active_interface>'
		.'<hosts><host>catalog</host><domain>lab.test</domain><ip>192.0.2.98</ip></hosts>'
		.'<hosts><host>manual</host><domain>lab.test</domain><ip>192.0.2.99</ip></hosts></unbound></freesense>');
	umask(0077);
	file_put_contents($credential, 'fsk_000000000001_'.$secret);
	exit;
}
$key = file_get_contents($credential);
$request = static function(string $path,?string $operation=null,array $body=[]) use ($key,$origin): array {
	$headers = ['Authorization: Bearer '.$key];
	if ($operation !== null) { array_push($headers,'Origin: '.$origin,'X-FreeSense-Command: '.$operation,'Content-Type: application/json'); }
	$context = stream_context_create(['http'=>['timeout'=>3,'method'=>$operation === null ? 'GET' : 'PUT','header'=>$headers,
		'content'=>$operation === null ? '' : json_encode($body, JSON_THROW_ON_ERROR)]]);
	$result = file_get_contents($origin.'/api/v1/services/dhcp/'.$path,false,$context);
	if ($result === false) { throw new RuntimeException('The scoped DHCP API failed.'); }
	return json_decode($result,true,flags:JSON_THROW_ON_ERROR)['data'];
};
$catalog = $request('lan/mappings');
$revision = ['interface'=>'lan','revision'=>$catalog['revision']];
$existing = $catalog['mappings'][0]['id'] ?? null;
$record = ['mac'=>'02:00:00:00:00:01','hostname'=>'hall','address'=>'192.0.2.99','registrationDomain'=>'floor.test'];
switch ($action) {
	case 'create':
		$request('mappings','createDhcpMapping',['hostname'=>'printer','address'=>'192.0.2.100','mac'=>$record['mac']]+$revision);
		break;
	case 'enable':
		$request('registration','saveDhcpRegistration',['revision'=>$request('registration')['revision'],'enabled'=>true]);
		break;
	case 'move':
	case 'override':
	case 'exclude':
		if ($action !== 'move') { $record['registrationPolicy'] = $action === 'override' ? 'enable' : 'disable'; }
		if ($action === 'override') {
			$request('registration','saveDhcpRegistration',['revision'=>$request('registration')['revision'],'enabled'=>false]);
		}
		$request('mappings/edit','editDhcpMapping',['id'=>$existing]+$record+$revision);
		break;
	case 'collision':
		$request('mappings/edit','editDhcpMapping',['id'=>$existing,'hostname'=>'catalog','registrationDomain'=>'lab.test','registrationPolicy'=>'enable']+$record+$revision);
		break;
	case 'delete':
		$request('mappings/remove','removeDhcpMapping',['id'=>$existing]+$revision);
		break;
	default: exit(64);
}
echo 'Scoped DHCP HTTP command passed ('.$action.").\n";
