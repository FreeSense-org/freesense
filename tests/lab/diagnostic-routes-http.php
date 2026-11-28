<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Diagnostics\SnapshotCollector;

if ($argc!==3 || PHP_OS!=='FreeBSD' || trim((string)shell_exec('/sbin/sysctl -n security.jail.jailed'))!=='1') {
	throw new RuntimeException('Run in the private route diagnostics VNET with its System prefix and test device.');
}
[, $prefix,$device]=$argv;
require "$prefix/FreeSense/autoload.php";
if (!SnapshotCollector::validDevice($device)) throw new RuntimeException('Invalid fixture device.');
$work=rtrim(sys_get_temp_dir(),'/').'/fs-route-read-'.bin2hex(random_bytes(10));
if (!mkdir($work,0700)) throw new RuntimeException('Could not initialize private fixture.');
$process=null;
try {
	$secret=rtrim(strtr(base64_encode(random_bytes(32)),'+/','-_'),'=');
	$store=new ConfigurationStore($work);
	$xml='<freesense format="2.0"><interfaces><wan><enable/><if>'.$device.'</if></wan></interfaces><system>'
		.'<user><name>reader</name><priv>page-system-restapi-keys</priv><priv>page-diagnostics-routingtables</priv></user></system><restapi><enable/>'
		.'<apitoken><username>reader</username><id>000000000001</id><scopes>diagnostics:read</scopes><hash>'.hash('sha256',$secret)
		.'</hash></apitoken></restapi></freesense>';
	$store->save($xml);
	$socket=stream_socket_server('tcp://127.0.0.1:0'); $address=stream_socket_get_name($socket,false); fclose($socket);
	$void=['file','/dev/null','a'];
	$process=proc_open(['/bin/sh',"$prefix/sbin/freesense-web",explode(':',$address)[1]],[['file','/dev/null','r'],$void,$void],$pipes,null,['FREESENSE_CONFIG_DIR'=>$work]+getenv());
	if (!is_resource($process)) throw new RuntimeException('Local management did not start.');
	for ($i=0;$i<80;$i++) {
		$ready=@stream_socket_client("tcp://$address",timeout:0.1); if ($ready) { fclose($ready); break; } usleep(50000);
	}
	$get=static function(string $query,int $expected) use ($address,$secret): array {
		$context=stream_context_create(['http'=>['timeout'=>3,'ignore_errors'=>true,'header'=>['Authorization: Bearer fsk_000000000001_'.$secret]]]);
		$reply=@file_get_contents("http://$address/api/v1/diagnostics/routes".$query,false,$context);
		$status=(http_get_last_response_headers() ?? [])[0] ?? '';
		if (!preg_match('/^HTTP\/[\d.]+ '.$expected.' /',$status) || !is_string($reply)) throw new RuntimeException('Unexpected HTTP outcome for kernel routing diagnostics.');
		return json_decode($reply,true,flags:JSON_THROW_ON_ERROR);
	};
	$v4=$get('?family=ipv4&network=203.0.113.0%2F27&interface=wan',200)['data'];
	$v6=$get('?family=ipv6&network=2001%3Adb8%3A99%3A%3A%2F64&interface=wan',200)['data'];
	if ($v4['matched']!==1 || $v4['rows'][0]['gateway']!=='192.0.2.2' || !is_int($v4['rows'][0]['mtu']) || $v4['rows'][0]['mtu']<1
		|| $v6['matched']!==1 || $v6['rows'][0]['gateway']!=="fe80::2%$device") {
		throw new RuntimeException('HTTP route projection differs from the configured test hops.');
	}
	$store->save(str_replace('page-diagnostics-routingtables','page-system-staticroutes',$xml));
	$get('?family=unknown',403);
	echo "Read-only scoped HTTP returned both kernel routes; configured-route operator refused before parsing filters.\n";
} finally {
	if (is_resource($process)) { proc_terminate($process); proc_close($process); }
	foreach (new DirectoryIterator($work) as $file) if ($file->isFile()) unlink($file->getPathname());
	rmdir($work);
}
