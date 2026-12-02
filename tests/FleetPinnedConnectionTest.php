<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Fleet\PinnedConnection;
use FreeSense\Management\ServerCertificate;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

if (($argv[1] ?? '') === 'origin') {
	$context = stream_context_create(['ssl'=>['local_cert'=>$argv[2], 'local_pk'=>$argv[3]]]);
	$listener = stream_socket_server('tcp://127.0.0.1:0', $errno, $error, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, $context);
	echo stream_socket_get_name($listener, false), "\n";
	fflush(STDOUT);
	$client = stream_socket_accept($listener, 8);
	if (!$client) exit(1);
	stream_set_timeout($client, 5);
	if (!@stream_socket_enable_crypto($client, true, STREAM_CRYPTO_METHOD_TLS_SERVER)) exit($argv[4] === 'refuse' ? 0 : 1);
	$headers = '';
	while (strlen($headers) < 8192 && ($line = fgets($client)) !== false && $line !== "\r\n") $headers .= $line;
	if ($argv[4] === 'refuse') exit(str_contains($headers, 'Authorization:') ? 1 : 0);
	if (!str_contains($headers, "Host: [fd00::99]:8444\r\n") || !str_contains($headers, "Authorization: Bearer synthetic\r\n")) exit(1);
	$payload = $argv[4] === 'large' || $argv[4] === 'oversized-status' ? json_encode(['synthetic'=>str_repeat('x',131072)],JSON_THROW_ON_ERROR) : '{"ok":true}';
	fwrite($client,"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: ".strlen($payload)."\r\n\r\n".$payload);
	fclose($client);
	exit(0);
}

$root = sys_get_temp_dir() . '/fs-fleet-pin-' . bin2hex(random_bytes(6));
mkdir($root, 0700);
try {
	$cert = ServerCertificate::forAddress($root . '/tls', '192.0.2.10', true);
	foreach (['accept','refuse','large','oversized-status'] as $case) {
		$authority = '[fd00::99]:8444';
		$pin = $case === 'refuse' ? str_repeat('0',64) : $cert->fingerprint;
		$origin = proc_open([PHP_BINARY, __FILE__, 'origin', $cert->certificate, $cert->key, $case],
			[0=>['file','/dev/null','r'],1=>['pipe','w'],2=>['file','/dev/null','w']], $pipes);
		if (!$origin) throw new RuntimeException('Cannot start the synthetic origin.');
		try {
			$address = trim((string)fgets($pipes[1]));
			if (!preg_match('/\A127\.0\.0\.1:([1-9][0-9]+)\z/', $address, $match)) throw new RuntimeException('Origin unavailable.');
			PinnedConnection::cloudflare($root . '/config', $authority, $pin, (int)$match[1]);
			try {
				[$code, $reply] = PinnedConnection::forPeer($root . '/config', $authority, $pin)->request('GET', $case === 'large' ? FreeSense\Fleet\NodeCallback::BACKUP_PATH : '/status', 'synthetic', null);
			} catch (RuntimeException $error) {
				if (!in_array($case,['refuse','oversized-status'],true)) throw $error;
				$code = 0;
			}
			if (!match ($case) { 'accept' => $code === 200 && $reply->ok === true, 'large' => $code === 200 && strlen($reply->synthetic) === 131072, default => $code === 0 }) throw new RuntimeException('Incorrect pin outcome.');
		} finally {
			fclose($pipes[1]);
			if (proc_close($origin) !== 0) throw new RuntimeException('Fleet origin received an unexpected request.');
		}
	}
	echo "Fleet loopback transport verified the origin certificate and preserved the HTTP authority.\n";
} finally {
	$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
	foreach ($files as $file) $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
	rmdir($root);
}
