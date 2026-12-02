<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Firewall\Automatic\ApiListenerPermits;
use FreeSense\Fleet\NodeCallback;
use FreeSense\Fleet\NodeNetworkListener;
use FreeSense\Fleet\MonitorAccess;
use FreeSense\Fleet\ProtocolServer;
use FreeSense\Management\ServerCertificate;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function expectCallback(bool $result, string $message): void {
	if (!$result) throw new RuntimeException($message);
}
$doc = new DOMDocument();
$doc->loadXML('<freesense format="2.0"><restapi><enable/></restapi><fleet><managed>fleet-monitor-v1</managed><overlay_address>fd00::2</overlay_address><controller_overlay>fd00::1</controller_overlay></fleet></freesense>');
$target = NodeCallback::fromDocument($doc)->permit();
expectCallback(ApiListenerPermits::fromDocument($doc)->input === [$target], 'Compile only the enrolled IPv6 /128 callback.');
foreach ([['sources'=>['any']], ['port'=>443], ['device'=>'lo0'], ['sources'=>['fd00::1/64']], ['to'=>['inet6'=>'fd01::2']]] as $change) {
	try { ApiListenerPermits::fromInput([array_replace($target,$change)]); }
	catch (InvalidArgumentException) { continue; }
	throw new RuntimeException('Accepted a broadened callback permit.');
}
$networkDoc = new DOMDocument();
$networkDoc->loadXML('<freesense format="2.0"><interfaces><lan><if>em0</if><enable/><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces></freesense>');
MonitorAccess::install($networkDoc,['node'=>'node-0123456789abcdef','controller'=>'https://controller.example','role'=>'monitor','transport'=>'direct',
	'overlay_address'=>'fd00::2','controller_overlay'=>'fd00::1'],str_repeat('a',12),str_repeat('0',64));
foreach (['direct'=>['192.0.2.1','192.0.2.2','em0'],'tailscale'=>['100.64.0.1','100.64.0.2','tailscale0']] as $method=>[$local,$peer,$interface]) {
	NodeNetworkListener::configure($networkDoc,$method,$local,$peer,false);
	$listener = NodeNetworkListener::fromDocument($networkDoc);
	$permit = $listener->permit();
	expectCallback($permit['sources'] === [$peer.'/32'] && $permit['to'] === ['inet'=>$local] && $permit['device'] === $interface
		&& $permit['port'] === 8444 && in_array($permit,ApiListenerPermits::fromDocument($networkDoc)->input,true),'Network listener broadened its source, interface or destination.');
	$addresses = [['name'=>$interface,'addresses'=>[['family'=>'inet','address'=>$local,'prefix'=>32]]]];
	$listener->verifyAddresses($addresses);
	foreach ([[],[...$addresses,['name'=>'lo0','addresses'=>$addresses[0]['addresses']]]] as $wrong) {
		try { $listener->verifyAddresses($wrong); } catch (RuntimeException) { continue; }
		throw new RuntimeException('An unavailable or multiply assigned address qualified as the Fleet listener.');
	}
	foreach ([['sources'=>[$peer.'/24']],['to'=>['inet'=>'0.0.0.0']],['port'=>443]] as $change) {
		try { ApiListenerPermits::fromInput([array_replace($permit,$change)]); } catch (InvalidArgumentException) { continue; }
		throw new RuntimeException('A broader Fleet network rule was admitted.');
	}
}
foreach ([['direct','192.0.2.99','192.0.2.2',false],['tailscale','192.0.2.1','100.64.0.2',false],['tailscale','100.64.0.1','100.64.0.2',true]] as $bad) {
	try { NodeNetworkListener::configure($networkDoc,...$bad); } catch (InvalidArgumentException) { continue; }
	throw new RuntimeException('Invalid Fleet listener assignment or role admitted.');
}
$proof = bin2hex(random_bytes(32));
function requestCallback(string $method, string $route, string $proof, string $provided, bool $managed = false, string $body = ''): int {
	[$worker,$client] = stream_socket_pair(STREAM_PF_UNIX,STREAM_SOCK_STREAM,STREAM_IPPROTO_IP);
	try {
		$content = $body === '' ? '' : "Content-Type: application/json\r\nContent-Length: " . strlen($body) . "\r\n";
		fwrite($client,"$method $route HTTP/1.0\r\nHost: local\r\nX-Fleet-Channel: $provided\r\n{$content}\r\n$body");
		ProtocolServer::serve($worker,$proof,static fn() => [200,['ok'=>true]],true,$managed);
		preg_match('/^HTTP\/1\.0 (\d{3})/',fgets($client),$line);
		return (int)$line[1];
	} finally { fclose($worker); fclose($client); }
}
expectCallback(requestCallback('GET',NodeCallback::PATH,$proof,$proof) === 200,'Approved callback path refused.');
foreach ([['POST',NodeCallback::PATH,$proof],['GET','/fleet/join/begin',$proof],['GET',NodeCallback::PATH,'wrong']] as [$method,$path,$provided]) {
	expectCallback(requestCallback($method,$path,$proof,$provided) === 400,'Unregistered broker command or caller accepted.');
}
expectCallback(requestCallback('GET',NodeCallback::BACKUP_PATH,$proof,$proof) === 400,'A heartbeat-only transport admitted backup export.');
expectCallback(requestCallback('GET',NodeCallback::BACKUP_PATH,$proof,$proof,true) === 200,'Managed single-purpose backup route did not dispatch.');
expectCallback(requestCallback('POST',NodeCallback::BACKUP_PATH,$proof,$proof,true,'{}') === 400,'Backup export accepted a mutation.');
expectCallback(requestCallback('GET',NodeCallback::DNS_PATH,$proof,$proof) === 400,'A heartbeat-only origin admitted DNS reads.');
expectCallback(requestCallback('GET',NodeCallback::DNS_PATH,$proof,$proof,true) === 200,'Managed origin refused DNS preview.');
expectCallback(requestCallback('POST',NodeCallback::DNS_PATH,$proof,$proof,true,'{}') === 200,'Managed origin refused a JSON DNS operation.');
expectCallback(requestCallback('POST',NodeCallback::DNS_PATH,$proof,'wrong',true,'{}') === 400,'An unauthorized channel admitted DNS writes.');
expectCallback(requestCallback('POST',NodeCallback::PATH,$proof,$proof,true,'{}') === 400,'Managed origin admitted heartbeat mutation.');
$dir = sys_get_temp_dir() . '/fs-fleet-origin-' . bin2hex(random_bytes(8));
mkdir($dir,0700);
try {
	$tls = ServerCertificate::forAddress($dir . '/tls','192.0.2.2',true);
	$origin = ProtocolServer::nginx('127.0.0.1','127.0.0.1:18444','127.0.0.1',$tls,$dir,$proof,true,'fd00::2');
	expectCallback(str_contains($origin,'listen 127.0.0.1:18444 ssl;') && str_contains($origin,'allow 127.0.0.1;')
		&& str_contains($origin,'if ($http_host != "[fd00::2]:8444")') && str_contains($origin,'proxy_set_header Host "[fd00::2]:8444"')
		&& str_contains($origin,'location = ' . NodeCallback::PATH) && !str_contains($origin,'listen [fd00::2]'), 'Invalid loopback origin boundary.');
	$listener = NodeNetworkListener::fromDocument($networkDoc);
	$network = ProtocolServer::nginx($listener->address,$listener->address . ':8444',$listener->peer,$tls,$dir,$proof,true,'fd00::2',false,$listener);
	expectCallback(str_contains($network,'listen 100.64.0.1:8444 ssl;') && str_contains($network,'allow 100.64.0.2;') && str_contains($network,'deny all;')
		&& str_contains($network,'if ($http_host != "[fd00::2]:8444")'),'External address must preserve enrollment authority and source restriction.');
	$overlay = ProtocolServer::nginx('fd00::2','[fd00::2]:8444','fd00::1',$tls,$dir,$proof,true);
	expectCallback(str_contains($overlay,'listen [fd00::2]:8444 ssl;') && str_contains($overlay,'allow fd00::1;')
		&& str_contains($overlay,'deny all;') && !str_contains($overlay,'127.0.0.1'), 'Invalid overlay boundary.');
} finally {
	$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST);
	foreach ($files as $file) $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
	rmdir($dir);
}
echo "Fleet callback permit, HTTPS origin binding, and restricted broker operations passed.\n";
