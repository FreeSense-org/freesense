<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Report the endpoints of a bounded connection between private packet-test jails. */
if (PHP_OS !== 'FreeBSD' || $argc !== 7 || !preg_match('/^fspt_[A-Za-z0-9]{8}_(lan|wan)$/D', gethostname())) exit(64);
[, $role, $source, $destination, $port, $sourcePort, $expected] = $argv;
foreach ([$source, $destination, $expected] as $ip) {
	if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)
		|| !preg_match('/\A(?:192\.0\.2|198\.51\.100|203\.0\.113)\./', $ip)) exit(64);
}
foreach ([$port, $sourcePort] as $number) {
	if (!ctype_digit($number) || (int)$number < 26000 || (int)$number > 26999) exit(64);
}
if ($role === 'server') {
	$listener = stream_socket_server("tcp://$destination:$port");
	if (!$listener) exit(1);
	echo "ready\n";
	fflush(STDOUT);
	$stream = @stream_socket_accept($listener, 3, $peer);
	if (!$stream) exit(2);
	$local = stream_socket_get_name($stream, false);
	fwrite($stream, "$local $peer\n");
	exit(0);
}
if ($role !== 'client') exit(64);
$context = stream_context_create(['socket' => ['bindto' => "$source:$sourcePort"]]);
$stream = @stream_socket_client("tcp://$destination:$port", $errno, $reason, 2, STREAM_CLIENT_CONNECT, $context);
if (!$stream) exit(2);
stream_set_timeout($stream, 2);
$reply = trim((string)fgets($stream, 100));
$seen = explode(' ', $reply);
if (count($seen) !== 2 || explode(':', $seen[1])[0] !== $expected) exit(1);
if ($destination !== '198.51.100.3' && $seen[1] !== "$expected:$sourcePort") exit(1);
echo "TCP $source:$sourcePort -> $destination:$port; receiver observed $reply\n";
