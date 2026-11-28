<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\VirtualIp\VirtualIpReceipt;
use FreeSense\Network\VirtualIp\VirtualIps;
use FreeSense\Network\VirtualIp\VirtualIpService;

if ($argc !== 3 || PHP_OS !== 'FreeBSD' || trim((string)shell_exec('/sbin/sysctl -n security.jail.jailed')) !== '1'
	|| trim((string)shell_exec('/usr/bin/id -u')) !== '0') {
	throw new RuntimeException('Run only as root inside the private FreeBSD Virtual IP fixture jail.');
}
[, $prefix, $directory] = $argv;
require "$prefix/FreeSense/autoload.php";
$source = new ConfigurationStore($directory);
$doc = $source->document();
$receipt = (new VirtualIpReceipt($directory))->read();
$draft = VirtualIps::draft($doc);
$links = VirtualIps::approvedLinks($doc,$draft['addresses']);
if (count($links)!==4 || $receipt['active'] !== $links || $receipt['boot'] !== VirtualIpReceipt::boot()) {
	throw new RuntimeException('Run after confirming the four fixture aliases on this boot.');
}
$work = rtrim(sys_get_temp_dir(), '/') . '/fs-vip-http-' . bin2hex(random_bytes(12));
if (!mkdir($work,0700)) throw new RuntimeException('Cannot initialize the private HTTP fixture.');
$process = null;
try {
	$system = $doc->documentElement->getElementsByTagName('system')->item(0) ?? $doc->documentElement->appendChild($doc->createElement('system'));
	if ($doc->getElementsByTagName('restapi')->length || $system->getElementsByTagName('user')->length) {
		throw new RuntimeException('Expected the synthetic network fixture without operator accounts.');
	}
	$secret = rtrim(strtr(base64_encode(random_bytes(32)),'+/','-_'),'=');
	$user = $system->appendChild($doc->createElement('user'));
	foreach (['name'=>'vip-test','priv'=>'page-firewall-virtualipaddresses'] as $key=>$value) $user->appendChild($doc->createElement($key,$value));
	$user->appendChild($doc->createElement('priv','page-system-restapi-keys'));
	$rest = $doc->documentElement->appendChild($doc->createElement('restapi'));
	$rest->appendChild($doc->createElement('enable'));
	$token = $rest->appendChild($doc->createElement('apitoken'));
	foreach (['username'=>'vip-test','id'=>'000000000001','scopes'=>'firewall.virtual-ips:write','hash'=>hash('sha256',$secret)] as $key=>$value) {
		$token->appendChild($doc->createElement($key,$value));
	}
	(new ConfigurationStore($work))->save($doc->saveXML());
	(new VirtualIpReceipt($work))->save($receipt);
	$socket = stream_socket_server('tcp://127.0.0.1:0');
	$address = stream_socket_get_name($socket,false);
	fclose($socket);
	$port = explode(':',$address)[1];
	$void = ['file','/dev/null','a'];
	$process = proc_open(['/bin/sh',"$prefix/sbin/freesense-web",$port],[['file','/dev/null','r'],$void,$void],$pipes,
		null,['FREESENSE_CONFIG_DIR'=>$work]+getenv());
	if (!is_resource($process)) throw new RuntimeException('Could not start the local management router.');
	$origin = "http://$address";
	$request = static function(string $path, ?string $revision=null) use ($origin,$secret): array {
		$headers = ['Authorization: Bearer fsk_000000000001_'.$secret];
		if ($revision!==null) array_push($headers,'Origin: '.$origin,'Content-Type: application/json','X-FreeSense-Command: applyVirtualIps');
		$context = stream_context_create(['http'=>['method'=>$revision===null?'GET':'PUT','timeout'=>4,'ignore_errors'=>true,'header'=>$headers,
			'content'=>$revision===null?'':json_encode(['revision'=>$revision],JSON_THROW_ON_ERROR)]]);
		$json = @file_get_contents($origin.'/api/v1/firewall/virtual-ips'.$path,false,$context);
		$status = (http_get_last_response_headers() ?? [])[0] ?? '';
		$reply = is_string($json) ? json_decode($json,true) : null;
		if (!str_starts_with($status,'HTTP/1.1 200') && !str_starts_with($status,'HTTP/1.0 200')) {
			preg_match('/^HTTP\/[\d.]+ ([0-9]{3})/', $status, $match);
			$code = $reply['error']['code'] ?? '';
			throw new RuntimeException('The fixture management request failed (HTTP '.($match[1] ?? 'no response').', code '.
				(is_string($code) && preg_match('/\A[a-z_]{1,40}\z/',$code) ? $code : 'unknown').', URL wrapper '.
				(in_array('http',stream_get_wrappers(),true) && ini_get('allow_url_fopen') ? 'enabled':'disabled').').');
		}
		return $reply['data'];
	};
	for ($i=0;$i<80;$i++) {
		$ready = @stream_socket_client("tcp://$address",timeout:0.1);
		if ($ready) { fclose($ready); break; }
		if (!proc_get_status($process)['running']) throw new RuntimeException('Management router exited before readiness.');
		usleep(50000);
	}
	$list = $request('');
	$target = VirtualIpService::digest($links);
	if ($list['revision']!==$draft['revision'] || $list['confirmed']['active']!==$target
		|| $request('/apply',$list['revision'])['active']!==$target || $request('')['confirmed']['addresses']!==array_values($links)) {
		throw new RuntimeException('An idempotent HTTP apply failed to preserve the confirmed interface configuration.');
	}
	echo "Authenticated HTTP listed and reapplied all four confirmed native virtual IPs.\n";
} finally {
	if (is_resource($process)) { proc_terminate($process); proc_close($process); }
	foreach (new DirectoryIterator($work) as $entry) if ($entry->isFile() && !$entry->isLink()) unlink($entry->getPathname());
	rmdir($work);
}
