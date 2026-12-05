<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;

if (PHP_OS !== 'FreeBSD' || php_uname('n') !== 'router.services.test'
	|| trim((string)shell_exec('/sbin/sysctl -n security.jail.jailed')) !== '1') exit(64);
require '/usr/local/FreeSense/autoload.php';
$store = new ConfigurationStore('/cf/conf/freesense');
$phase = $argv[1] ?? '';
if ($phase === 'init') {
	$if = $argv[2];
	if (!preg_match('/^epair\d+a$/D',$if)) exit(64);
	$store->initialize();
	$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>'.$if.'</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces>'
		.'<dhcpd><lan><enable/><range><from>192.0.2.10</from><to>192.0.2.18</to></range><gateway>192.0.2.1</gateway><dnsserver>192.0.2.1</dnsserver></lan></dhcpd>'
		.'<unbound><enable/><active_interface>lo0</active_interface><hosts><host>inventory</host><domain>services.test</domain><ip>192.0.2.1</ip></hosts></unbound></freesense>');
	exit;
}
if ($phase === 'launch-owners') {
	$listener = stream_socket_server('tcp://127.0.0.1:19422');
	$marker = fopen('/tmp/parent-descriptor', 'x+');
	if ($listener === false || $marker === false) throw new RuntimeException('Could not establish parent descriptor fixture.');
	foreach (['dhcp4', 'resolver'] as $owner) {
		$process = proc_open(['/usr/local/sbin/freesense-' . $owner, 'apply'], [
			0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['redirect', 1],
			7 => $listener, 31 => $marker,
		], $pipes);
		if (!is_resource($process)) throw new RuntimeException('Could not launch the service owner.');
		$output = stream_get_contents($pipes[1], 2048);
		fclose($pipes[1]);
		if (proc_close($process) !== 0) throw new RuntimeException('Native launch failed for ' . $owner);
		echo $output;
	}
	fclose($listener);
	fclose($marker);
	exit;
}
function request(#[SensitiveParameter] ?string $token, ?string $action = null, string $service = 'filterlog', string $command = 'controlService'): array {
	$host = '127.0.0.1:19421';
	$socket = stream_socket_client('tcp://'.$host,timeout:2);
	stream_set_timeout($socket,12);
	$target = $action === null ? 'GET /api/v1/status/services' : 'PUT /api/v1/status/services/action';
	$headers = [$target.' HTTP/1.1','Host: '.$host,'Connection: close'];
	if ($token !== null) $headers[] = 'Authorization: Bearer '.$token;
	$body = '';
	if ($action !== null) {
		$body = json_encode(['service'=>$service,'action'=>$action,'confirm'=>true],JSON_THROW_ON_ERROR);
		array_push($headers,'Origin: http://'.$host,'Content-Type: application/json','X-FreeSense-Command: '.$command,'Content-Length: '.strlen($body));
	}
	fwrite($socket,implode("\r\n",$headers)."\r\n\r\n".$body);
	$response = stream_get_contents($socket,131072);
	fclose($socket);
	[$head,$bytes] = array_pad(explode("\r\n\r\n",$response,2),2,'');
	if (!preg_match('~^HTTP/1\.[01] (\d+)~',$head,$m)) throw new RuntimeException('No HTTP response.');
	return [(int)$m[1],json_decode($bytes,true,flags:JSON_THROW_ON_ERROR)];
}
function expect(array $reply, int $status): array {
	if ($reply[0]!==$status) throw new RuntimeException('Expected HTTP '.$status.', received '.$reply[0].' '.($reply[1]['error']['code']??''));
	return $reply[1]['data']??[];
}
$credentials = [];
try {
	$store->editDocument(static function(DOMDocument $doc) use (&$credentials): void {
		if ($doc->getElementsByTagName('system')->length || $doc->getElementsByTagName('restapi')->length) throw new RuntimeException('Expected an isolated fixture.');
		$system = $doc->documentElement->appendChild($doc->createElement('system'));
		$api = $doc->documentElement->appendChild($doc->createElement('restapi'));
		$api->appendChild($doc->createElement('enable'));
		foreach ([['reader','page-status-services','status.services:read'],['operator','page-status-services','status.services:write'],
			['other-page','page-status-gateways','status.services:write'],['other-scope','page-status-services','logs:read']] as [$name,$priv,$scope]) {
			$owner = $system->appendChild($doc->createElement('user'));
			foreach ([['name',$name],['priv',$priv],['priv','page-system-restapi-keys']] as [$k,$v]) $owner->appendChild($doc->createElement($k,$v));
			$key = $api->appendChild($doc->createElement('apitoken'));
			$secret = rtrim(strtr(base64_encode(random_bytes(32)),'+/','-_'),'=');
			$id = bin2hex(random_bytes(6));
			foreach (['username'=>$name,'id'=>$id,'hash'=>hash('sha256',$secret),'scopes'=>$scope] as $k=>$v) $key->appendChild($doc->createElement($k,$v));
			$credentials[$name] = "fsk_{$id}_$secret";
		}
	});
	if ($phase === 'permissions') {
		$cases = [
			'anonymous'=>[request(null),401],
			'other_page'=>[request($credentials['other-page']),403],
			'other_scope'=>[request($credentials['other-scope']),403],
			'reader_start'=>[request($credentials['reader'],'start'),403],
			'wrong_page_stop'=>[request($credentials['other-page'],'stop'),403],
			'wrong_scope_restart'=>[request($credentials['other-scope'],'restart'),403],
			'unsupported_owner'=>[request($credentials['operator'],'stop','resolver'),422],
			'unsupported_action'=>[request($credentials['operator'],'reload'),422],
		];
		$result = [];
		foreach ($cases as $name=>[$reply,$status]) { expect($reply,$status); $result[$name]=$status; }
	} elseif ($phase === 'read') {
		$rows = expect(request($credentials['reader']),200);
		$result = array_column($rows,'state','id');
		if ($result !== ['dhcp4'=>$argv[2],'resolver'=>$argv[3],'filterlog'=>$argv[4]]) throw new RuntimeException('Unexpected service observations: '.json_encode($result));
		foreach ($rows as $row) if (array_keys($row)!==['id','name','description','state']) throw new RuntimeException('Extra service detail in row.');
	} elseif (in_array($phase,['start','stop','restart'],true)) {
		$result = expect(request($credentials['operator'],$phase),200);
		if ($result!==['service'=>'filterlog','state'=>$phase==='stop'?'stopped':'running']) throw new RuntimeException('HTTP control returned an unexpected state.');
	} else exit(64);
	echo json_encode($result,JSON_THROW_ON_ERROR),"\n";
} finally {
	$store->editDocument(static function(DOMDocument $doc): void {
		foreach (['restapi','system'] as $name) $doc->getElementsByTagName($name)->item(0)?->remove();
	});
}
