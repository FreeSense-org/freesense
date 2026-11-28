<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* A single synthetic lease for the private upstream peer in wan-vnet.sh. */
require dirname(__DIR__, 2) . '/src/usr/local/FreeSense/autoload.php';
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\System\CommandOutput;
$host = gethostname();
if (PHP_OS_FAMILY !== 'BSD' || !is_string($host) || !preg_match('/^fswan_[a-zA-Z0-9]{8}_peer$/D', $host)
	|| trim(CommandOutput::read(['/sbin/sysctl', '-n', 'security.jail.jailed'])->stdout) !== '1') {
	exit(64);
}
$devices = (new SnapshotCollector())->collect()->devices;
unset($devices['lo0']);
if (count($devices) !== 1 || !preg_match('/^epair[0-9]+b$/D', array_key_first($devices))
	|| reset($devices)['inet'] !== [['address' => '198.51.100.1', 'prefix' => 24]]) {
	exit(64);
}
$socket = stream_socket_server('udp://0.0.0.0:67', $errno, $error, STREAM_SERVER_BIND,
	stream_context_create(['socket' => ['so_broadcast' => true]]));
if ($socket === false) {
	exit(1);
}
stream_set_timeout($socket, 30);
echo "ready\n";
function option(int $id, string $data): string { return chr($id) . chr(strlen($data)) . $data; }
$renewal = ($argv[1] ?? '') === '--renewal';
for ($n = 0; $n < 12; $n++) {
	$request = stream_socket_recvfrom($socket, 1500);
	if ($request === false || strlen($request) < 244 || ord($request[0]) !== 1 || substr($request, 236, 4) !== "\x63\x82\x53\x63") {
		exit(1);
	}
	$type = null;
	for ($i = 240; $i < strlen($request);) {
		$id = ord($request[$i++]);
		if ($id === 255) { break; }
		if ($id === 0) { continue; }
		$length = ord($request[$i++]);
		if ($id === 53 && $length === 1) { $type = ord($request[$i]); }
		$i += $length;
	}
	if (!in_array($type, [1, 3], true)) { continue; }
	$server = inet_pton('198.51.100.1');
	$header = "\x02" . substr($request, 1, 2) . "\0" . substr($request, 4, 8) . str_repeat("\0", 4)
		. inet_pton('198.51.100.2') . $server . str_repeat("\0", 4) . substr($request, 28, 16)
		. str_repeat("\0", 192) . "\x63\x82\x53\x63";
	$renewing = $type === 3 && substr($request, 12, 4) === inet_pton('198.51.100.2');
	$duration = $renewal && !$renewing ? 40 : 900;
	$reply = $header . option(53, chr($type === 1 ? 2 : 5)) . option(54, $server)
		. option(51, pack('N', $duration)) . option(58, pack('N', $duration === 40 ? 6 : 450))
		. option(59, pack('N', $duration === 40 ? 20 : 750)) . option(1, inet_pton('255.255.255.0')) . option(3, $server) . "\xff";
	if (stream_socket_sendto($socket, str_pad($reply, 300, "\0"), 0, '198.51.100.255:68') === false) { exit(1); }
	echo $type === 1 ? "offer\n" : "ack\n";
	if ($renewing) { echo "renewal ack\n"; }
	if ($type === 3 && (!$renewal || $renewing)) { exit; }
}
exit(1);
