<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
$sockets = [];
$endpoints = ['udp://192.0.2.20:7514', 'udp://[2001:db8:54::20]:7515', 'udp://192.0.2.20:7516'];
foreach ($endpoints as $i => $endpoint) {
	$sockets[$i] = stream_socket_server($endpoint, $number, $error, STREAM_SERVER_BIND);
	if (!$sockets[$i]) throw new RuntimeException("Could not bind fixture UDP receiver $i.");
}
touch('/receipts/ready');
while (true) {
	$read = $sockets;
	$w = $e = null;
	if (stream_select($read, $w, $e, 2) === false) throw new RuntimeException('UDP receiver failed.');
	foreach ($read as $i => $socket) {
		$message = stream_socket_recvfrom($socket, 8192, 0, $source);
		if (is_string($message) && preg_match('/\bFSCASE-([a-z0-9]+)-(filter|ordinary)\b/', $message, $m)) {
			file_put_contents('/receipts/packets', json_encode([$m[1], $m[2], $endpoints[$i], $source], JSON_THROW_ON_ERROR) . "\n", FILE_APPEND | LOCK_EX);
		}
	}
}
