<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

if (!preg_match('/\Afswan_[a-zA-Z0-9]{8}_(?:lan|client)\z/', (string)gethostname()) || $argc < 6) {
	exit(64);
}
[$program, $mode, $dir, $protocol, $port, $label] = $argv;
$target = "$protocol://192.0.2.2:$port";
$deadline = hrtime(true) + 120_000_000_000;
if ($mode === 'server') {
	$server = stream_socket_server($target, $number, $error, STREAM_SERVER_BIND | ($protocol === 'tcp' ? STREAM_SERVER_LISTEN : 0));
	if (!$server || !touch("$dir/$label.ready")) {
		exit(1);
	}
	$sockets = [$server];
	while (hrtime(true) < $deadline && !file_exists("$dir/stop")) {
		$read = $sockets;
		$write = $except = null;
		if (stream_select($read, $write, $except, 0, 100000) === false) {
			exit(2);
		}
		foreach ($read as $socket) {
			if ($protocol === 'udp') {
				$payload = stream_socket_recvfrom($socket, 128, 0, $peer);
				if (is_string($payload)) {
					stream_socket_sendto($socket, $payload, 0, $peer);
				}
			} elseif ($socket === $server) {
				if ($client = stream_socket_accept($server, 1)) {
					$sockets[(int)$client] = $client;
				}
			} else {
				$payload = fgets($socket, 128);
				if (is_string($payload)) {
					fwrite($socket, $payload);
				} else {
					unset($sockets[(int)$socket]);
					fclose($socket);
				}
			}
		}
	}
	exit(0);
}
$source = $argv[6];
$ctx = stream_context_create(['socket' => ['bindto' => $source]]);
$socket = @stream_socket_client($target, $number, $error, 1.0, STREAM_CLIENT_CONNECT, $ctx);
if (!$socket) {
	exit($mode === 'deny' && $protocol === 'tcp' && $number === 60 ? 0 : 1);
}
stream_set_timeout($socket, 1);
function exchanged($socket, string $message): bool {
	$message .= "\n";
	return @fwrite($socket, $message) === strlen($message) && fgets($socket, 128) === $message;
}
if ($mode !== 'hold') {
	$reply = exchanged($socket, $label);
	exit((($mode === 'pass' && $reply) || ($mode === 'deny' && !$reply && stream_get_meta_data($socket)['timed_out'])) ? 0 : 1);
}
$previous = '';
while (hrtime(true) < $deadline && !file_exists("$dir/stop")) {
	$phase = @file_get_contents("$dir/phase");
	if (is_string($phase) && $phase !== $previous) {
		$previous = $phase;
		if (!exchanged($socket, "$label-$phase") || !touch("$dir/$label.$phase")) {
			exit(1);
		}
	}
	usleep(20000);
}
