<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dns\ResolverOptions;

if ($argc !== 4 || PHP_OS !== 'FreeBSD' || trim((string)shell_exec('/sbin/sysctl -n security.jail.jailed')) !== '1') exit(64);
[, $prefix, $dir, $operation] = $argv;
require "$prefix/FreeSense/autoload.php";
$source = new ConfigurationStore("$dir/settings");
$secretFile = "$dir/acl-fixture-credential";
if ($operation === 'initialize') {
	$secret = rtrim(strtr(base64_encode(random_bytes(32)),'+/','-_'),'=');
	$source->editDocument(function(DOMDocument $doc) use($secret): void {
		if ($doc->getElementsByTagName('system')->length || $doc->getElementsByTagName('restapi')->length) throw new RuntimeException('Expected the private VNET fixture.');
		$system = $doc->documentElement->appendChild($doc->createElement('system'));
		$user = $system->appendChild($doc->createElement('user'));
		$user->appendChild($doc->createElement('name','acl-fixture'));
		foreach (['page-services-dnsresolver-acls','page-system-restapi-keys'] as $grant) $user->appendChild($doc->createElement('priv',$grant));
		$rest = $doc->documentElement->appendChild($doc->createElement('restapi'));$rest->appendChild($doc->createElement('enable'));
		$token = $rest->appendChild($doc->createElement('apitoken'));
		foreach (['id'=>'000000000001','username'=>'acl-fixture','scopes'=>'services.dns:write','hash'=>hash('sha256',$secret)] as $key=>$value) {
			$token->appendChild($doc->createElement($key,$value));
		}
	});
	FreeSense\Config\PrivateFile::replace($secretFile,$secret);
	exit;
}
$origin = 'http://127.0.0.1:18963';
$path = '/api/v1/services/dns/access-lists';
$token = 'fsk_000000000001_'.file_get_contents($secretFile);
$request = static function(string $suffix='',?string $command=null,?array $data=null,int $expected=200) use($token,$origin,$path): array {
	$headers = ['Authorization: Bearer '.$token];
	$options = ['method'=>$data===null?'GET':'PUT','timeout'=>8,'ignore_errors'=>true];
	if ($data !== null) {
		$options['content'] = json_encode($data,JSON_THROW_ON_ERROR);
		array_push($headers,'Content-Type: application/json','Origin: '.$origin,'X-FreeSense-Command: '.$command);
	}
	$options['header']=$headers;
	$body=@file_get_contents($origin.$path.$suffix,false,stream_context_create(['http'=>$options]));
	preg_match('/\AHTTP\/[\d.]+ ([0-9]{3})/',(http_get_last_response_headers() ?? [])[0] ?? '',$match);
	$decoded=is_string($body)?json_decode($body,true):null;
	if ((int)($match[1] ?? 0)!==$expected || !is_array($decoded)) throw new RuntimeException("ACL fixture request $suffix returned ".($match[1] ?? 'no status').'.');
	return $decoded['data'] ?? [];
};
$revision = $request()['revision'];
if ($operation === 'loopback') {
	$result = $request('','createDnsAccessList',['revision'=>$revision,'name'=>'Explicit loopback ranges','action'=>'allow','description'=>'',
		'networks'=>[['network'=>'126.0.0.0/7','description'=>''],['network'=>'::/127','description'=>'']]]);
	$revision = $result['revision'];
}
if ($operation === 'seed') {
	$lists = [
		'refuse'=>['192.0.2.0/24','2001:db8:85::3'],
		'allow'=>['192.0.2.2','2001:db8:85::2'],
		'deny'=>['192.0.2.3'],'allow_snoop'=>['192.0.2.5'],'deny_non_local'=>['192.0.2.6'],'refuse_non_local'=>['192.0.2.7'],
	];
	foreach ($lists as $action=>$prefixes) {
		$result = $request('','createDnsAccessList',['revision'=>$revision,'name'=>$action,'action'=>$action,'description'=>'VNET','networks'=>array_map(
			fn($network)=>['network'=>$network,'description'=>''], $prefixes)]);
		$revision = $result['revision'];
	}
	$request('/apply','applyDnsAccessLists',['revision'=>str_repeat('0',64)],409);
}
if ($operation === 'advanced' || $operation === 'unrelated') {
	$source->editDocument(static function(DOMDocument $doc) use ($operation): void {
		$before = ResolverOptions::snapshot($doc);
		ResolverOptions::replace($doc,['revision'=>$before['revision'],($operation==='advanced'?ResolverOptions::MANUAL_ACCESS:'hideversion')=>true]);
	});
	$request('/apply','applyDnsAccessLists',['revision'=>$revision],409);
	echo "PASS ACL-only HTTP refused pending $operation settings\n";
} elseif (in_array($operation,['seed','apply','loopback'],true)) {
	$request('/apply','applyDnsAccessLists',['revision'=>$revision]);
	echo "PASS scoped native ACL HTTP apply\n";
} else throw new RuntimeException('Unknown fixture step.');
