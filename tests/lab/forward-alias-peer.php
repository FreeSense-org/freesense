<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\System\CommandOutput;

require dirname(__DIR__, 2) . '/src/usr/local/FreeSense/autoload.php';

const TARGETS = [21510, 21511, 21521, 31510, 31520];
if ($argc !== 7 || PHP_OS !== 'FreeBSD' || trim(CommandOutput::read(['/sbin/sysctl', '-n', 'security.jail.jailed'])->stdout) !== '1') {
	exit(64);
}
[, $role, $proto, $source, $from, $public, $expected] = $argv;
$jail = $role === 'serve' ? 'lan' : ($source === '203.0.113.2' ? 'exta' : 'extb');
if (!in_array($role, ['serve', 'client'], true) || !in_array($proto, ['tcp', 'udp'], true)
	|| !in_array($source, ['203.0.113.2', '203.0.113.34', '203.0.113.35'], true)
	|| !preg_match('/\Afspt_[A-Za-z0-9]{8}_' . $jail . '\z/', gethostname() ?: '')
	|| !ctype_digit($from) || (int)$from < 45000 || (int)$from > 45999
	|| !in_array($public, ['21509', '21510', '21511', '21512', '21520', '21521'], true) || !ctype_digit($expected)
	|| !in_array((int)$expected, [0, ...TARGETS], true)) {
	exit(64);
}
$body = "FreeSense $proto $source:$from to 198.51.100.1:$public\n";
$flags = STREAM_SERVER_BIND | ($proto === 'tcp' ? STREAM_SERVER_LISTEN : 0);
if ($role === 'serve') {
	$services = [];
	foreach (TARGETS as $target) {
		$socket = stream_socket_server("$proto://192.0.2.2:$target", $err, $detail, $flags);
		if (!$socket) {
			exit(1);
		}
		$services[$target] = $socket;
	}
	echo "ready\n";
	fflush(STDOUT);
	$read = $services;
	$write = $except = null;
	$result = stream_select($read, $write, $except, 3);
	if ($result !== 1) {
		exit($result === 0 ? 2 : 1);
	}
	$socket = reset($read);
	$target = array_search($socket, $services, true);
	if ($proto === 'tcp') {
		$connection = stream_socket_accept($socket, 1, $peer);
		if (!$connection) {
			exit(1);
		}
		stream_set_timeout($connection, 2);
		$request = fgets($connection, 128);
	} else {
		$request = stream_socket_recvfrom($socket, 128, 0, $peer);
	}
	if ($request !== $body || $peer !== "$source:$from" || $target !== (int)$expected) {
		exit(1);
	}
	$receipt = "Received by 192.0.2.2:$target from $peer\n";
	$written = $proto === 'tcp' ? fwrite($connection, $receipt) : stream_socket_sendto($socket, $receipt, 0, $peer);
	exit($written === strlen($receipt) ? 0 : 1);
}
$context = stream_context_create(['socket' => ['bindto' => "$source:$from"]]);
$connection = @stream_socket_client("$proto://198.51.100.1:$public", $err, $detail, 1, STREAM_CLIENT_CONNECT, $context);
if (!$connection) {
	exit(2);
}
stream_set_timeout($connection, 1);
if (fwrite($connection, $body) !== strlen($body)) {
	exit(1);
}
$reply = fgets($connection, 128);
if ($reply === false) {
	exit(2);
}
if ($reply !== "Received by 192.0.2.2:$expected from $source:$from\n" || stream_socket_get_name($connection, true) !== "198.51.100.1:$public") {
	exit(1);
}
echo "PASS $proto $source:$from -> 198.51.100.1:$public -> 192.0.2.2:$expected; reverse reply verified.\n";
