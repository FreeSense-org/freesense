<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* One bounded TCP or UDP exchange between the private upstream and LAN VNETs. */

require dirname(__DIR__, 2) . '/src/usr/local/FreeSense/autoload.php';

use FreeSense\System\CommandOutput;

if ($argc !== 7 || PHP_OS !== 'FreeBSD' || trim(CommandOutput::read(['/sbin/sysctl', '-n', 'security.jail.jailed'])->stdout) !== '1') {
	exit(64);
}
[, $role, $protocol, $address, $public, $target, $source] = $argv;
$host = gethostname();
if (!in_array($protocol, ['tcp', 'udp'], true) || !in_array($address, ['192.0.2.2', '198.51.100.1'], true)
	|| !in_array($role, ['serve', 'client'], true) || !is_string($host)
	|| !preg_match('/\Afspt_[a-zA-Z0-9]{8}_' . ($role === 'serve' ? 'lan' : 'upstreamclient') . '\z/', $host)) {
	exit(64);
}
foreach ([$public, $target, $source] as $port) {
	if (!ctype_digit($port) || (int)$port < 1024 || (int)$port > 65535) {
		exit(64);
	}
}
$request = "FreeSense forward $source\n";
$receipt = "Delivered to 192.0.2.2:$target from 203.0.113.2:$source\n";
if ($role === 'serve') {
	$flags = STREAM_SERVER_BIND | ($protocol === 'tcp' ? STREAM_SERVER_LISTEN : 0);
	$server = stream_socket_server("$protocol://192.0.2.2:$target", $error, $detail, $flags);
	if ($server === false) {
		exit(1);
	}
	echo "ready\n";
	fflush(STDOUT);
	$read = [$server];
	$write = $except = null;
	$ready = stream_select($read, $write, $except, 3);
	if ($ready !== 1) {
		exit($ready === 0 ? 2 : 1);
	}
	if ($protocol === 'tcp') {
		$stream = stream_socket_accept($server, 1, $peer);
		if ($stream === false) {
			exit(1);
		}
		stream_set_timeout($stream, 2);
		$body = fgets($stream, 128);
	} else {
		$body = stream_socket_recvfrom($server, 128, 0, $peer);
	}
	if ($body !== $request || $peer !== "203.0.113.2:$source") {
		exit(1);
	}
	$sent = $protocol === 'tcp' ? fwrite($stream, $receipt) : stream_socket_sendto($server, $receipt, 0, $peer);
	exit($sent === strlen($receipt) ? 0 : 1);
}
$context = stream_context_create(['socket' => ['bindto' => "203.0.113.2:$source"]]);
$socket = @stream_socket_client("$protocol://$address:$public", $error, $detail, 1, STREAM_CLIENT_CONNECT, $context);
if ($socket === false) {
	exit(2);
}
stream_set_timeout($socket, 1);
if (fwrite($socket, $request) !== strlen($request)) {
	exit(1);
}
$response = fgets($socket, 128);
if ($response === false) {
	exit(2);
}
if ($response !== $receipt || stream_socket_get_name($socket, true) !== "$address:$public") {
	exit(1);
}
echo "$protocol reply from $address:$public. $receipt";
