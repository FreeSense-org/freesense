<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Live\InterfaceSample;
use FreeSense\Live\StatusWebSocket;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

$ticket = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
$key = base64_encode(random_bytes(16));
$headers = "GET /ws/v1/status HTTP/1.1\r\nHost: 192.0.2.1:8443\r\nOrigin: https://192.0.2.1:8443\r\n"
	. "Upgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: $key\r\n"
	. "X-FreeSense-Live-Peer: 192.0.2.30\r\nSec-WebSocket-Protocol: freesense.stats.v1, ticket.$ticket";
$accept = base64_encode(sha1($key . '258EAFA5-E914-47DA-95CA-C5AB0DC85B11', true));
assert(StatusWebSocket::lanOpening($headers) === [101,$accept,$ticket,'192.0.2.30','https://192.0.2.1:8443']);
foreach (['', ':443'] as $port) {
	$default = str_replace(':8443', $port, $headers);
	assert(StatusWebSocket::lanOpening($default) === [101,$accept,$ticket,'192.0.2.30','https://192.0.2.1']);
}
foreach ([
	['Origin: https://192.0.2.1:8443', 'Origin: https://192.0.2.1', 403],
	['Host: 192.0.2.1:8443', 'Host: name.invalid:8443', 403],
	['192.0.2.30', '192.0.2.30/32', 403],
	['X-FreeSense-Live-Peer:', 'X-Forwarded-For:', 403],
	['Origin: https://', 'Origin: http://', 403],
	['/ws/v1/status ', '/ws/v1/status?stream=1 ', 400],
	['HTTP/1.1', "HTTP/1.1\r\nX-FreeSense-Live-Peer: 192.0.2.40", 400],
	['Upgrade: websocket', "Content-Length: 1\r\nUpgrade: websocket", 400],
	['Upgrade: websocket', 'Upgrade: h2c', 400],
	['Version: 13', 'Version: 12', 426],
] as [$before, $after, $expected]) {
	assert(StatusWebSocket::lanOpening(str_replace($before, $after, $headers))[0] === $expected);
}
foreach (['192.0.2.1:0','192.0.2.1:0443','192.0.2.1:65536','192.0.2.1/', '224.0.0.1', '127.0.0.1'] as $authority) {
	assert(StatusWebSocket::lanOrigin($authority) === null);
}

$row = ['name'=>'lan','description'=>str_repeat('x',161),'device'=>'em0','enabled'=>true,
	'link'=>['state'=>'up','media'=>'Ethernet'],'counters'=>['in_bytes'=>37,'out_bytes'=>28],'addresses'=>['192.0.2.1']];
$expected = ['name'=>'lan','description'=>str_repeat('x',160),'device'=>'em0','enabled'=>true,
	'link'=>['state'=>'up'],'counters'=>$row['counters']];
assert(InterfaceSample::rows([]) === []);
assert(InterfaceSample::rows(array_fill(0,128,$row)) === array_fill(0,128,$expected));
try {
	InterfaceSample::rows(array_fill(0,129,$row));
	throw new LogicException('Expected the live row limit.');
} catch (RuntimeException) {}
echo "LAN handshake authority, private client metadata, protocol and shared projection passed.\n";
