<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use FreeSense\Network\Routing\StaticRouteReceipt;

if (($argc!==5 && !($argc===6 && in_array($argv[5],['history','groups'],true))) || PHP_OS!=='FreeBSD' || trim((string)shell_exec('/sbin/sysctl -n security.jail.jailed'))!=='1') {
	throw new RuntimeException('Run in the isolated gateway monitor lab with its System prefix, configuration, gateway ID and expected state.');
}
[, $prefix,$directory,$id,$expected]=$argv;
require "$prefix/FreeSense/autoload.php";
$original=new ConfigurationStore($directory);
$doc=$original->document();
if ($doc->getElementsByTagName('restapi')->length || $doc->getElementsByTagName('user')->length) {
	throw new RuntimeException('Expected the account-free synthetic routing fixture.');
}
$temp=realpath(sys_get_temp_dir());
if ($temp===false) throw new RuntimeException('The private test directory is unavailable.');
$work=$temp.'/fs-gateway-http-'.bin2hex(random_bytes(10));
if (!mkdir($work,0700)) throw new RuntimeException('Could not initialize private fixture.');
$process=null;
try {
	$source=$directory.'/static-route-ownership.json';
	if (file_exists($source)) {
		(new StaticRouteReceipt($directory))->read();
		PrivateFile::replace($work.'/static-route-ownership.json',file_get_contents($source));
	}
	$secret=rtrim(strtr(base64_encode(random_bytes(32)),'+/','-_'),'=');
	$system=$doc->getElementsByTagName('system')->item(0)??$doc->documentElement->appendChild($doc->createElement('system'));
	$user=$system->appendChild($doc->createElement('user'));
	$user->appendChild($doc->createElement('name','monitor-reader'));
	$user->appendChild($doc->createElement('priv','page-system-restapi-keys'));
	$page=$user->appendChild($doc->createElement('priv','page-status-gateways'));
	$api=$doc->documentElement->appendChild($doc->createElement('restapi'));
	$api->appendChild($doc->createElement('enable'));
	$token=$api->appendChild($doc->createElement('apitoken'));
	foreach (['id'=>'000000000001','username'=>'monitor-reader','scopes'=>'status:read','hash'=>hash('sha256',$secret)] as $key=>$value) {
		$token->appendChild($doc->createElement($key,$value));
	}
	$store=new ConfigurationStore($work);
	$store->save($doc->saveXML());
	$socket=stream_socket_server('tcp://127.0.0.1:0');
	$address=stream_socket_get_name($socket,false);
	fclose($socket);
	$void=['file','/dev/null','a'];
	$process=proc_open(['/bin/sh',"$prefix/sbin/freesense-web",explode(':',$address)[1]],[['file','/dev/null','r'],$void,$void],
		$pipes,null,['FREESENSE_CONFIG_DIR'=>$work]+getenv());
	if (!is_resource($process)) throw new RuntimeException('Local management did not start.');
	for ($i=0;$i<80;$i++) {
		$ready=@stream_socket_client("tcp://$address",timeout:.1);
		if ($ready) { fclose($ready); break; }
		if (!proc_get_status($process)['running']) throw new RuntimeException('Local management exited before readiness.');
		usleep(50000);
	}
	$request=static function(string $path,int $expectedCode,?string $command=null,array $fields=[]) use ($address,$secret): array {
		$client=stream_socket_client("tcp://$address",timeout:3);
		if ($client===false) throw new RuntimeException('Could not connect to the local gateway status listener.');
		try {
			stream_set_timeout($client,5);
			$method=$command===null?'GET':'PUT';
			$body=$command===null?'':json_encode($fields,JSON_THROW_ON_ERROR);
			$extra=$command===null?'':"Content-Type: application/json\r\nContent-Length: ".strlen($body)."\r\nOrigin: http://$address\r\nX-FreeSense-Command: $command\r\n";
			$request="$method $path HTTP/1.0\r\nHost: $address\r\nConnection: close\r\nAuthorization: Bearer fsk_000000000001_$secret\r\n$extra\r\n$body";
			if (fwrite($client,$request)!==strlen($request)) throw new RuntimeException('Could not send the gateway status request.');
			$response=stream_get_contents($client,1048577);
		} finally { fclose($client); }
		if (!is_string($response) || strlen($response)>1048576) throw new RuntimeException('Invalid gateway status response size.');
		[$headers,$body]=array_pad(explode("\r\n\r\n",$response,2),2,'');
		preg_match('/\AHTTP\/[\d.]+ ([0-9]{3})\b/',$headers,$match);
		$status=(int)($match[1]??0);
		$data=json_decode($body,true);
		if ($status!==$expectedCode || !is_array($data)) {
			$code=$data['error']['code']??'unavailable';
			if (!is_string($code) || !preg_match('/\A[a-z_]{1,40}\z/',$code)) $code='unknown';
			throw new RuntimeException("Gateway status HTTP expected $expectedCode and received $status ($code).");
		}
		return $data;
	};
	$get=static fn(string $query,int $code):array=>$request('/api/v1/status/gateways'.$query,$code);
	$reply=$get('?state='.rawurlencode($expected),200)['data'];
	$found=array_find($reply['gateways'],static fn(array $row):bool=>$row['id']===$id);
	if (!$found || $found['state']!==$expected || $reply['counts'][$expected]<1) {
		throw new RuntimeException('The scoped HTTP snapshot did not include the expected monitored gateway state.');
	}
	if (($argv[5] ?? '')==='history') {
		$archive=$get('/history?range=10m',200)['data'];
		if ($archive['step']!==60 || count($archive['t'])!==10) throw new RuntimeException('History alignment mismatch.');
		foreach (['WAN default IPv4','WAN default IPv6','AdditionalWAN','NoEcho'] as $name) {
			$row=$archive['gateways'][$name] ?? [];
			$delay=$row['delay'] ?? []; $loss=$row['loss'] ?? [];
			if (count($delay)!==10 || count($loss)!==10 || array_slice($loss,-2)!==array_fill(0,2,$name==='NoEcho' ? 100 : 0)
				|| ($name==='NoEcho' ? array_slice($delay,-2)!==[null,null] : count(array_filter(array_slice($delay,-2),'is_numeric'))!==2)) {
				throw new RuntimeException('History did not match the live IPv4, IPv6 or silent peer for both UTC minutes.');
			}
		}
		echo "Authenticated history HTTP returned two observed UTC minutes of IPv4/IPv6 RTT and measured 100% loss with unknown RTT.\n";
	}
	if (($argv[5] ?? '')==='groups') {
		$exercise = require __DIR__.'/gateway-group-approval.php';
		$exercise($store,$doc,$page,$token,$request,$id);
	}
	$page->nodeValue='page-system-gateways';
	$store->save($doc->saveXML());
	$get('?state=unknown',403);
	if (($argv[5] ?? '')==='history') $get('/history?range=invalid',403);
	echo "Authenticated HTTP displayed the expected gateway measurement; a routing-only grant was refused.\n";
} finally {
	if (is_resource($process)) { proc_terminate($process); proc_close($process); }
	foreach (new DirectoryIterator($work) as $file) if ($file->isFile()) unlink($file->getPathname());
	rmdir($work);
}
