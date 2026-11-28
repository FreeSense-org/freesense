<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Auth\ApiIdentity;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Live\StatusSocketServer;
use FreeSense\Live\StatusTickets;
use FreeSense\Live\StatusWebSocket;

$base = dirname(__DIR__) . '/src/usr/local';
require "$base/FreeSense/autoload.php";
if (($argv[1] ?? '') === 'short-session') {
	$cfg = new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR'));
	(new StatusSocketServer(new StatusTickets(getenv('FREESENSE_LIVE_DIR')), getenv('FREESENSE_WEB_ORIGIN'),
		(int)getenv('FREESENSE_LIVE_PORT'), $cfg->document(...), static fn(): array => [], 1, 2))->run();
}

function expectLive(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}
function readExactLive(mixed $socket, int $length): string {
	$data = '';
	while (strlen($data) < $length) {
		$chunk = fread($socket, $length - strlen($data));
		expectLive(is_string($chunk) && $chunk !== '', 'Incomplete live frame.');
		$data .= $chunk;
	}
	return $data;
}
function liveFrame(mixed $socket): array {
	$header = readExactLive($socket, 2);
	$length = ord($header[1]);
	if ($length === 126) {
		$length = unpack('n', readExactLive($socket, 2))[1];
	}
	expectLive($length <= 65535, 'Unexpected server frame length.');
	return [ord($header[0]) & 15, readExactLive($socket, $length)];
}
function liveControl(mixed $socket): array {
	for ($i = 0; $i < 6; $i++) {
		[$opcode, $data] = liveFrame($socket);
		if ($opcode !== 1) {
			return [$opcode, $data];
		}
	}
	throw new RuntimeException('Expected a live control response.');
}
function liveSend(mixed $socket, string $text): void {
	$mask = random_bytes(4);
	fwrite($socket, "\x81" . chr(0x80 | strlen($text)) . $mask . ($text ^ substr(str_repeat($mask, 40), 0, strlen($text))));
}
/** Collect JSON text messages for $seconds; stops early at a close frame. */
function liveCollect(mixed $socket, float $seconds, ?string $until = null): array {
	$end = microtime(true) + $seconds;
	$messages = [];
	while (($left = $end - microtime(true)) > 0) {
		$read = [$socket];
		$write = $except = null;
		if (stream_select($read, $write, $except, 0, (int)($left * 1e6)) < 1) {
			break;
		}
		[$op, $body] = liveFrame($socket);
		if ($op !== 1) {
			$messages[] = ['type' => 'frame', 'opcode' => $op, 'code' => strlen($body) >= 2 ? unpack('n', $body)[1] : 0];
			break;
		}
		$messages[] = json_decode($body, true, flags: JSON_THROW_ON_ERROR);
		if ($until !== null && end($messages)['type'] === $until) {
			break;
		}
	}
	return $messages;
}
function liveTypes(array $messages): array {
	return array_values(array_unique(array_column($messages, 'type')));
}
function liveOpen(int $port, string $origin, string $token, int $version = 13): array {
	$socket = stream_socket_client("tcp://127.0.0.1:$port", timeout: 2);
	expectLive($socket !== false, 'Cannot connect to live listener.');
	stream_set_timeout($socket, 8);
	$key = base64_encode(random_bytes(16));
	fwrite($socket, "GET /ws/v1/status HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nUpgrade: websocket\r\n"
		. "Connection: keep-alive, Upgrade\r\nSec-WebSocket-Version: $version\r\nOrigin: $origin\r\nSec-WebSocket-Key: $key\r\n"
		. "Sec-WebSocket-Protocol: freesense.stats.v1, ticket.$token\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n");
	$headers = '';
	while (is_string($line = fgets($socket)) && $line !== "\r\n") {
		$headers .= $line;
	}
	if (str_starts_with($headers, 'HTTP/1.1 101')) {
		$accept = base64_encode(sha1($key . '258EAFA5-E914-47DA-95CA-C5AB0DC85B11', true));
		expectLive(str_contains($headers, "Sec-WebSocket-Accept: $accept\r\n")
			&& str_contains($headers, "Sec-WebSocket-Protocol: freesense.stats.v1\r\n") && !str_contains($headers, $token),
			'Invalid or disclosing protocol selection.');
	}
	return [$socket, $headers];
}

$dir = realpath(sys_get_temp_dir()) . '/freesense-live-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
mkdir("$dir/tickets", 0700);
$origin = 'http://127.0.0.1:9856';
$listener = stream_socket_server('tcp://127.0.0.1:0');
$port = (int)substr(strrchr(stream_socket_get_name($listener, false), ':'), 1);
fclose($listener);
$env = ['FREESENSE_CONFIG_DIR' => $dir, 'FREESENSE_LIVE_DIR' => "$dir/tickets",
	'FREESENSE_WEB_ORIGIN' => $origin, 'FREESENSE_LIVE_PORT' => (string)$port] + getenv();
$start = static function (array $args) use ($env, $port) {
	$proc = proc_open([PHP_BINARY, ...$args], [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes, env_vars: $env);
	for ($i = 0; $i < 200; $i++) {
		$probe = @stream_socket_client("tcp://127.0.0.1:$port", timeout: 0.1);
		if ($probe !== false) {
			fclose($probe);
			return $proc;
		}
		usleep(25000);
	}
	proc_terminate($proc);
	proc_close($proc);
	throw new RuntimeException('Live listener did not start.');
};
$stop = static function (&$process): void {
	if (is_resource($process)) {
		proc_terminate($process);
		proc_close($process);
	}
	$process = null;
};
$proc = null;
try {
	$secret = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
	$verifier = hash('sha256', $secret);
	$xml = '<freesense format="2.0"><interfaces/><system><user><name>reader</name><priv>page-system-restapi-keys</priv>'
		. '<priv>page-status-interfaces</priv></user></system><restapi><enable/><apitoken><id>012345abcdef</id><username>reader</username>'
		. "<hash>$verifier</hash><scopes>status:read</scopes></apitoken></restapi></freesense>";
	$cfg = new ConfigurationStore($dir);
	$cfg->initialize();
	$cfg->save($xml);
	$identity = ApiIdentity::authenticate($cfg->document(), 'Bearer fsk_012345abcdef_' . $secret, time());
	expectLive($identity !== null, 'Fixture did not authenticate.');
	$binding = $identity->credentialBinding();
	foreach (['<revoked/>', '<expires>1</expires>'] as $invalid) {
		$doc = ConfigurationDocument::parse(str_replace('<apitoken>', "<apitoken>$invalid", $xml));
		expectLive(ApiIdentity::resume($doc, $binding, time()) === null, 'Invalid key resumed.');
	}
	foreach ([str_replace($verifier, str_repeat('a', 64), $xml), str_replace('<user>', '<user><disabled/>', $xml)] as $invalid) {
		expectLive(ApiIdentity::resume(ConfigurationDocument::parse($invalid), $binding, time()) === null, 'Replaced key or disabled user resumed.');
	}
	$tickets = new StatusTickets("$dir/tickets");
	foreach (['localhost', 'https://example.org', 'http://127.0.0.1:0', 'http://127.0.0.1:65536', 'http://127.0.0.1/'] as $invalid) {
		expectLive(!StatusTickets::validOrigin($invalid), 'Invalid browser origin accepted.');
	}
	$changed = ConfigurationDocument::parse(str_replace('status:read', 'logs:read', $xml));
	$restricted = ApiIdentity::resume($changed, $binding, time());
	expectLive($restricted !== null && !$restricted->allows(ApiPermission::Interfaces), 'Changed status scope ignored.');
	try {
		$tickets->issue($restricted, $origin);
		throw new LogicException('Restricted status ticket issued.');
	} catch (RuntimeException) {}
	$now = time();
	$clock = function () use (&$now): int { return $now; };
	$expires = new StatusTickets("$dir/tickets", $clock);
	$future = $expires->issue($identity, $origin);
	$now--;
	expectLive($expires->redeem($future, $origin) === null, 'Ticket from a future timestamp accepted.');
	$now++;
	$old = $expires->issue($identity, $origin);
	$now += 30;
	expectLive($expires->redeem($old, $origin) === null, 'Expired ticket accepted.');
	$ticket = $tickets->issue($identity, $origin);
	$records = file_get_contents("$dir/tickets/status-tickets.json");
	foreach ([$ticket, $secret, $verifier] as $sensitive) {
		expectLive(!str_contains($records, $sensitive), 'Live storage contains a reusable secret.');
	}
	expectLive((fileperms("$dir/tickets/status-tickets.json") & 0777) === 0600, 'Live storage permissions.');
	$proc = $start(["$base/sbin/freesense-live-stats"]);
	[$socket, $headers] = liveOpen($port, $origin, $ticket, 12);
	expectLive(str_starts_with($headers, 'HTTP/1.1 426') && str_contains($headers, "Sec-WebSocket-Version: 13\r\n"),
		'Unsupported version did not report the available protocol version.');
	fclose($socket);
	foreach ([[$origin, str_repeat('Z', 43)], ['http://127.0.0.1:9857', $ticket]] as [$testOrigin, $testToken]) {
		[$socket, $headers] = liveOpen($port, $testOrigin, $testToken);
		expectLive(str_starts_with($headers, 'HTTP/1.1 403'), 'Unauthenticated or wrong-origin handshake accepted.');
		fclose($socket);
	}
	[$socket, $headers] = liveOpen($port, $origin, $ticket);
	expectLive(str_starts_with($headers, 'HTTP/1.1 101'), 'Ticket failed the real upgrade.');
	[$again, $reply] = liveOpen($port, $origin, $ticket);
	expectLive(str_starts_with($reply, 'HTTP/1.1 403'), 'Ticket replay accepted.');
	fclose($again);
	[$op, $body] = liveFrame($socket);
	$event = json_decode($body, true, flags: JSON_THROW_ON_ERROR);
	expectLive($op === 1 && $event['type'] === 'interfaces' && $event['data'] === [] && is_int($event['at']), 'Expected a measured sample.');
	$mask = random_bytes(4);
	fwrite($socket, "\x89\x82" . $mask . ('hi' ^ substr($mask, 0, 2)));
	[$op, $pong] = liveControl($socket);
	expectLive($op === 10 && $pong === 'hi', 'Ping did not receive the matching pong.');
	$cfg->save(str_replace('<apitoken>', '<apitoken><revoked/>', $xml));
	[$op, $close] = liveControl($socket);
	expectLive($op === 8 && unpack('n', $close)[1] === 1008, 'Live credential revocation failed.');
	fclose($socket);
	$groupXml = str_replace(['<user>', '<priv>page-status-interfaces</priv>', '</system>'], ['<user><uid>2001</uid>', '',
		'<group><name>viewers</name><scope>local</scope><member>2001</member><priv>api-status-read</priv></group></system>'], $xml);
	$cfg->save($groupXml);
	$member = ApiIdentity::authenticate($cfg->document(), 'Bearer fsk_012345abcdef_' . $secret, time());
	[$socket, $headers] = liveOpen($port, $origin, $tickets->issue($member, $origin));
	expectLive(str_starts_with($headers, 'HTTP/1.1 101'), 'Group member could not subscribe.');
	expectLive(liveFrame($socket)[0] === 1, 'Group member did not receive a status sample.');
	$cfg->save(str_replace('<member>2001</member>', '', $groupXml));
	[$op, $close] = liveControl($socket);
	expectLive($op === 8 && unpack('n', $close)[1] === 1008, 'Live group removal did not close the stream.');
	fclose($socket);
	$cfg->save(str_replace('<enable/>', '', $xml));
	[$socket, $headers] = liveOpen($port, $origin, $tickets->issue($identity, $origin));
	expectLive(str_starts_with($headers, 'HTTP/1.1 403'), 'Disabled API upgraded a connection.');
	fclose($socket);
	$cfg->save($xml);
	// Subscribe protocol. This reader may read interfaces but not the system status: the type is denied, never sampled.
	[$socket, $headers] = liveOpen($port, $origin, $tickets->issue($identity, $origin));
	liveSend($socket, '{"subscribe":["system"]}');
	// Default interface samples may precede the acknowledgement; nothing but the denial may follow it.
	$seen = liveCollect($socket, 2.5);
	while ($seen !== [] && $seen[0]['type'] === 'interfaces') {
		array_shift($seen);
	}
	expectLive(liveTypes($seen) === ['subscribed', 'denied'] && $seen[0]['types'] === ['system'] && $seen[1]['types'] === ['system'],
		'A type without its permission was not denied, or interfaces kept flowing after the subscription changed: ' . json_encode($seen));
	liveSend($socket, '{"subscribe":[]}');
	liveCollect($socket, 0.3);
	expectLive(liveTypes(liveCollect($socket, 2.5)) === [], 'An empty subscription still received samples.');
	foreach (['{"subscribe":["pf-counters"]}', '{"subscribe":"system"}', '{"subscribe":["system","system","interfaces"]}',
		'{"subscribe":["interfaces"],"x":1}', 'subscribe', '[]'] as $invalid) {
		liveSend($socket, $invalid);
		$reply = liveCollect($socket, 0.5, 'error');
		expectLive(liveTypes($reply) === ['error'] && $reply[0]['error'] === 'invalid_subscribe', "Invalid subscribe accepted: $invalid");
	}
	liveSend($socket, '{"subscribe":["interfaces"]}');
	expectLive(in_array('interfaces', liveTypes(liveCollect($socket, 2.5)), true), 'Resubscribing to interfaces gave no sample.');
	fclose($socket);
	$cfg->save(str_replace(['<priv>page-status-interfaces</priv>', 'status:read'],
		['<priv>page-status-interfaces</priv><priv>page-dashboard-all</priv>', 'status:read, system:read'], $xml));
	[$socket, $headers] = liveOpen($port, $origin, $tickets->issue($identity, $origin));
	$seen = liveCollect($socket, 1.5);
	expectLive(liveTypes($seen) === ['interfaces'], 'Without a subscribe message only interfaces are sent.');
	liveSend($socket, '{"subscribe":["system","interfaces"]}');
	$seen = liveCollect($socket, 2.5);
	$system = array_values(array_filter($seen, static fn(array $m): bool => $m['type'] === 'system'));
	expectLive($system !== [] && in_array('interfaces', liveTypes($seen), true) && !in_array('denied', liveTypes($seen), true)
		&& array_key_exists('cpu', $system[0]['data']) && array_key_exists('memory', $system[0]['data']) && array_key_exists('states', $system[0]['data'])
		&& is_int($system[0]['at']), 'The system sample was not delivered to a permitted reader: ' . json_encode($seen));
	fclose($socket);
	// A text frame above the control size is refused, as is a non-UTF-8 one.
	foreach ([[str_repeat('a', 126), 1009], ["\xff", 1007]] as [$text, $code]) {
		$frame = "\x81" . (strlen($text) > 125 ? chr(0x80 | 126) . pack('n', strlen($text)) : chr(0x80 | strlen($text))) . "abcd" . $text;
		[$op, $response] = StatusWebSocket::control($frame);
		expectLive($op === 8 && unpack('n', $response)[1] === $code, 'Oversized or malformed text frame accepted.');
	}
	$cfg->save($xml);
	[$socket, $headers] = liveOpen($port, $origin, $tickets->issue($identity, $origin));
	$mask = random_bytes(4);
	fwrite($socket, "\x88\x82" . $mask . (pack('n', 1000) ^ substr($mask, 0, 2)));
	[$op, $close] = liveControl($socket);
	expectLive($op === 8 && unpack('n', $close)[1] === 1000, 'Client close handshake failed.');
	fclose($socket);
	$stop($proc);
	$proc = $start([__FILE__, 'short-session']);
	[$socket, $headers] = liveOpen($port, $origin, $tickets->issue($identity, $origin));
	do {
		[$op, $frame] = liveFrame($socket);
	} while ($op === 1);
	expectLive($op === 8 && unpack('n', $frame)[1] === 1008, 'Live session did not expire.');
	fclose($socket);
	foreach (["\x89\x00", "\x09\x80", "\x88\x81abcdx"] as $invalid) {
		[$op, $response] = StatusWebSocket::control($invalid);
		expectLive($op === 8 && unpack('n', $response)[1] === 1002, 'Malformed control frame accepted.');
	}
	echo "LiveTransportTest OK\n";
} finally {
	$stop($proc);
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS),
		RecursiveIteratorIterator::CHILD_FIRST) as $file) {
		$file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
	}
	rmdir($dir);
}
