<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
if ($argc !== 4 || !in_array($argv[1],['server','client'],true) || !filter_var($argv[2],FILTER_VALIDATE_IP)
	|| !in_array($argv[3], ['wan','opt1'],true)) exit(64);
[, $mode, $host, $expected] = $argv;
$uri = 'tcp://' . (str_contains($host, ':') ? "[$host]" : $host) . ':26822';
if ($mode === 'server') {
	$listener = stream_socket_server($uri);
	if (!$listener) exit(1);
	echo "ready\n";
	flush();
	while ($peer = stream_socket_accept($listener,-1)) {
		fwrite($peer,$expected."\n");
		fclose($peer);
	}
} else {
	$s = @stream_socket_client($uri,$code,$diagnostic,2);
	if (!$s) exit(2);
	stream_set_timeout($s,2);
	$seen = trim((string)fgets($s,32));
	if ($seen !== $expected) {
		fwrite(STDERR, "Unexpected route reply: " . (in_array($seen,['wan','opt1'],true) ? $seen : 'missing') . " for $host.\n");
		exit(3);
	}
	echo "$host replied through $seen\n";
}
