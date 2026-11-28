<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Routing\StaticRouteReceipt;
use FreeSense\Network\Routing\StaticRouteService;
use FreeSense\Network\Routing\StaticRouting;

if ($argc !== 3 || PHP_OS !== 'FreeBSD' || trim((string)shell_exec('/sbin/sysctl -n security.jail.jailed')) !== '1'
	|| trim((string)shell_exec('/usr/bin/id -u')) !== '0') {
	throw new RuntimeException('Run as root inside the isolated FreeBSD static routing fixture.');
}
[, $prefix, $source] = $argv;
require "$prefix/FreeSense/autoload.php";
$document = (new ConfigurationStore($source))->document();
$original = (new StaticRouteReceipt($source))->read();
$draft = StaticRouting::draft($document);
$approved = StaticRouting::approved($document);
if (count($draft['gateways']) < 3 || count($original['owned']) < 2 || $original['active']['routes'] !== $approved
	|| $original['active']['definitions'] !== StaticRouting::definitions($document)) {
	throw new RuntimeException('Configure and confirm the test gateways and two or more live routes first.');
}
$directory = realpath(sys_get_temp_dir()) . '/fs-routing-http-' . bin2hex(random_bytes(12));
if (!mkdir($directory,0700)) throw new RuntimeException('Cannot initialize private routing HTTP test.');
$process = null;
try {
	$system = $document->getElementsByTagName('system')->item(0) ?? $document->documentElement->appendChild($document->createElement('system'));
	if ($document->getElementsByTagName('restapi')->length || $system->getElementsByTagName('user')->length) {
		throw new RuntimeException('Use the synthetic fixture without API configuration or users.');
	}
	$secret = rtrim(strtr(base64_encode(random_bytes(32)),'+/','-_'),'=');
	$user = $system->appendChild($document->createElement('user'));
	$user->appendChild($document->createElement('name','routing-fixture'));
	foreach (['page-system-restapi-keys','page-system-gateways'] as $grant) $user->appendChild($document->createElement('priv',$grant));
	$rest = $document->documentElement->appendChild($document->createElement('restapi'));
	$rest->appendChild($document->createElement('enable'));
	$token = $rest->appendChild($document->createElement('apitoken'));
	foreach (['id'=>'000000000001','username'=>'routing-fixture','scopes'=>'routing:write','hash'=>hash('sha256',$secret)] as $key=>$value) {
		$token->appendChild($document->createElement($key,$value));
	}
	$store = new ConfigurationStore($directory);
	$store->save($document->saveXML());
	(new StaticRouteReceipt($directory))->save($original);
	$active = (new StaticRouteService($store))->status('gateways')['active'];
	$reservation = stream_socket_server('tcp://127.0.0.1:0');
	$address = stream_socket_get_name($reservation,false);
	fclose($reservation);
	$null = ['file','/dev/null','a'];
	$process = proc_open(['/bin/sh',"$prefix/sbin/freesense-web",explode(':',$address)[1]],[['file','/dev/null','r'],$null,$null],$pipes,
		null,['FREESENSE_CONFIG_DIR'=>$directory]+getenv());
	if (!is_resource($process)) throw new RuntimeException('The private routing management service did not start.');
	for ($attempt = 0; $attempt < 80; $attempt++) {
		$ready = @stream_socket_client("tcp://$address",timeout:0.1);
		if ($ready) { fclose($ready); break; }
		if (!proc_get_status($process)['running']) throw new RuntimeException('The routing management server stopped.');
		usleep(50000);
	}
	$request = static function (string $path, int $expected, ?string $command=null, ?string $revision=null) use ($secret,$address): array {
		$origin = 'http://'.$address;
		$headers = ['Authorization: Bearer fsk_000000000001_'.$secret];
		if ($command !== null) array_push($headers,'Content-Type: application/json','Origin: '.$origin,'X-FreeSense-Command: '.$command);
		$options = ['method'=>$command === null ? 'GET' : 'PUT','header'=>$headers,'ignore_errors'=>true,'timeout'=>8];
		if ($command !== null) $options['content'] = json_encode(['revision'=>$revision],JSON_THROW_ON_ERROR);
		$body = @file_get_contents($origin.'/api/v1/routing/'.$path,false,stream_context_create(['http'=>$options]));
		preg_match('/\AHTTP\/[\d.]+ ([0-9]{3})/',(http_get_last_response_headers() ?? [])[0] ?? '',$match);
		$data = is_string($body) ? json_decode($body,true) : null;
		if ((int)($match[1] ?? 0) !== $expected || !is_array($data)) {
			$code = $data['error']['code'] ?? 'unavailable';
			throw new RuntimeException('Routing HTTP '.$path.' returned '.($match[1] ?? 'no status').' ('.(preg_match('/\A[a-z_]{1,40}\z/',$code) ? $code : 'unknown').').');
		}
		return $data['data'] ?? [];
	};
	$list = $request('gateways',200);
	if (count($list['rows']) !== count($draft['gateways']) || $list['revision'] !== $draft['revision'] || $list['confirmed']['active'] !== $active
		|| isset($list['routes'],$list['confirmed']['routes'])) throw new RuntimeException('Gateway HTTP projection differs from the confirmed fixture.');
	$request('routes',403);
	$request('routes/apply',403,'applyStaticRoutes',$draft['revision']);
	$request('gateways/apply',409,'applyGateways',str_repeat('0',64));
	$reply = $request('gateways/apply',200,'applyGateways',$draft['revision']);
	$after = (new StaticRouteReceipt($directory))->read();
	if ($reply !== ['active'=>$active] || $after['owned'] !== $original['owned'] || $after['active'] !== $original['active']) {
		throw new RuntimeException('Gateway-scoped HTTP reapply changed existing routes or disclosed other data.');
	}
	echo "Authenticated HTTP listed confirmed gateways, enforced cross-area grants and stale review, and preserved native route ownership after scoped apply.\n";
} finally {
	if (is_resource($process)) { proc_terminate($process); proc_close($process); }
	foreach (new DirectoryIterator($directory) as $entry) if ($entry->isFile() && !$entry->isLink()) unlink($entry->getPathname());
	rmdir($directory);
}
