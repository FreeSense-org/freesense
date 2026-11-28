<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Exchange bounded TCP/UDP probes on the private peers created by the VNET launcher. */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\System\CommandOutput;

require dirname(__DIR__, 2) . '/src/usr/local/FreeSense/autoload.php';

function labAssert(bool $condition, string $message): void {
	if (!$condition) {
		throw new RuntimeException($message);
	}
}

const REQUEST = "transport probe\n";
const REPLY = "transport reply\n";
const WAN_PEER = '198.51.100.2';
const JEXEC = '/usr/sbin/jexec';

function runPeer(string $role, string $protocol, string $source, int $port, int $dest): int {
	labAssert(trim(CommandOutput::read(['/sbin/sysctl', '-n', 'security.jail.jailed'])->stdout) === '1'
		&& preg_match('/^fspt_[A-Za-z0-9]{8}_' . ($role === 'serve' ? 'wan' : 'lan') . '$/D', gethostname()) === 1,
		'The transport probe needs its own VNET peer.');
	labAssert(in_array($protocol, ['tcp', 'udp'], true) && in_array($source, ['192.0.2.2', '192.0.2.3', '2001:db8:1::2', '2001:db8:1::3'], true)
		&& $port >= 1 && $port <= 65535 && $dest >= 1 && $dest <= 65535, 'Invalid lab selector.');
	$target = WAN_PEER;
	if (str_contains($source, ':')) {
		$source = "[$source]";
		$target = '[2001:db8:2::2]';
	}
	$endpoint = "$protocol://$target:$dest";
	if ($role === 'serve') {
		$flags = STREAM_SERVER_BIND | ($protocol === 'tcp' ? STREAM_SERVER_LISTEN : 0);
		$server = stream_socket_server($endpoint, $errno, $detail, $flags);
		labAssert($server !== false, 'Could not bind isolated WAN test port.');
		echo "ready\n";
		fflush(STDOUT);
		$read = [$server];
		$write = $except = null;
		$waiting = stream_select($read, $write, $except, 2);
		labAssert($waiting !== false, 'Cannot observe the WAN listener.');
		if ($waiting === 0) {
			return 2;
		}
		if ($protocol === 'udp') {
			$request = stream_socket_recvfrom($server, 64, 0, $peer);
			$sent = $request === REQUEST && $peer === "$source:$port" && stream_socket_sendto($server, REPLY, 0, $peer) === strlen(REPLY);
		} else {
			$socket = stream_socket_accept($server, 1, $peer);
			labAssert($socket !== false, 'Cannot accept the TCP probe.');
			stream_set_timeout($socket, 1);
			$sent = fgets($socket, 64) === REQUEST && $peer === "$source:$port" && fwrite($socket, REPLY) === strlen(REPLY);
		}
		labAssert($sent, 'The WAN peer received an unexpected request or source port.');
		return 0;
	}
	$context = stream_context_create(['socket' => ['bindto' => "$source:$port"]]);
	// A blocked TCP SYN times out. The WAN listener and the matching PF counter validate this outcome.
	set_error_handler(static fn(): bool => true, E_WARNING);
	try {
		$socket = stream_socket_client($endpoint, $errno, $detail, 1, STREAM_CLIENT_CONNECT, $context);
	} finally {
		restore_error_handler();
	}
	if ($socket === false) {
		return 2;
	}
	stream_set_timeout($socket, 1);
	labAssert(fwrite($socket, REQUEST) === strlen(REQUEST), 'Could not send the LAN request.');
	return fgets($socket, 64) === REPLY ? 0 : 2;
}

function exchange(string $lan, string $wan, string $proto, string $source, int $port, int $dest, bool $allowed): void {
	$args = [$proto, $source, (string)$port, (string)$dest];
	$peer = proc_open([JEXEC, $wan, PHP_BINARY, __FILE__, 'serve', ...$args], [1 => ['pipe', 'w']], $pipes);
	labAssert(is_resource($peer), 'Could not start the WAN listener.');
	try {
		stream_set_timeout($pipes[1], 3);
		labAssert(fgets($pipes[1]) === "ready\n", 'WAN listener did not become ready.');
		$client = CommandOutput::read([JEXEC, $lan, PHP_BINARY, __FILE__, 'client', ...$args], 256);
	} finally {
		fclose($pipes[1]);
		$serverStatus = proc_close($peer);
	}
	$expected = $allowed ? 0 : 2;
	labAssert($client->exitCode === $expected && $serverStatus === $expected,
		"Unexpected $proto delivery for source $port and destination $dest (client {$client->exitCode}, server $serverStatus).");
}

function rulePackets(string $router, int $index): int {
	$out = CommandOutput::read([JEXEC, $router, '/sbin/pfctl', '-vvsr'], 32768);
	labAssert($out->exitCode === 0 && preg_match('/^@' . $index . ' [^\n]+\n[^\n]*\bPackets:\s+(\d+)/m', $out->stdout, $m) === 1,
		'Cannot read the selected PF rule counter.');
	return (int)$m[1];
}

if (in_array($argv[1] ?? '', ['serve', 'client'], true) && $argc === 6) {
	exit(runPeer($argv[1], $argv[2], $argv[3], (int)$argv[4], (int)$argv[5]));
}
labAssert(PHP_OS === 'FreeBSD' && $argc === 6 && in_array($argv[1], ['suite', 'suite6'], true)
	&& preg_match('/^(fspt_[A-Za-z0-9]{8})_router$/D', $argv[2], $names) === 1
	&& $argv[3] === $names[1] . '_lan' && $argv[4] === $names[1] . '_wan' && preg_match('/^epair[0-9]+a$/D', $argv[5]) === 1,
	'Use firewall-traffic.sh --transport-lab.');
[, , $router, $lan, $wan, $inside] = $argv;
if ($argv[1] === 'suite6') {
	foreach ([['tcp', 34101, 18080, true, 4], ['udp', 34102, 18081, true, 5],
		['tcp', 34103, 18079, false, 0], ['udp', 34104, 18082, false, 0]] as [$proto, $port, $dest, $allow, $rule]) {
		$before = rulePackets($router, $rule);
		exchange($lan, $wan, $proto, '2001:db8:1::2', $port, $dest, $allow);
		$after = rulePackets($router, $rule);
		labAssert($after > $before, 'The selected IPv6 transport counter did not increase.');
		printf("IPv6 %s port %d %s, PF @%d packets %d -> %d\n", $proto, $dest,
			$allow ? 'returned its reply' : 'denied with no WAN delivery', $rule, $before, $after);
	}
	exit(0);
}
$dir = sys_get_temp_dir() . '/freesense-port-suite-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	exchange($lan, $wan, 'tcp', '192.0.2.3', 1, 65535, true);
	exchange($lan, $wan, 'udp', '192.0.2.3', 1, 65535, true);
	$config = new ConfigurationStore($dir);
	$config->save('<freesense format="2.0"><interfaces><lan><enable/><if>' . $inside . '</if></lan></interfaces></freesense>');
	$common = ['enabled' => true, 'source' => '192.0.2.2', 'destination' => WAN_PEER];
	$policy = new StoredPolicy($config);
	$policy->replace($policy->read()['revision'], [
		$common + ['action' => 'block', 'protocol' => 'tcp/udp', 'source_port' => 40102, 'destination_port' => 17000, 'destination_port_end' => 17002],
		$common + ['action' => 'pass', 'protocol' => 'tcp/udp', 'source_port' => 40100, 'source_port_end' => 40103,
			'destination_port' => 17000, 'destination_port_end' => 17002],
		$common + ['action' => 'pass', 'protocol' => 'tcp/udp', 'source_port' => 1, 'destination_port' => 65535],
		$common + ['action' => 'pass', 'protocol' => 'tcp', 'source_port' => 42000, 'destination_port' => 17009],
	]);
	$cli = [JEXEC, $router, '/usr/bin/env', 'FREESENSE_CONFIG_DIR=' . $dir, PHP_BINARY, dirname(__DIR__, 2) . '/src/usr/local/sbin/freesense-firewall'];
	$checked = CommandOutput::read([...$cli, 'check'], 2048);
	labAssert($checked->exitCode === 0, 'The saved transport candidate failed FreeBSD parsing.');
	$digest = json_decode($checked->stdout, true, flags: JSON_THROW_ON_ERROR)['candidate_sha256'];
	labAssert(CommandOutput::read([...$cli, 'apply', $digest], 2048)->exitCode === 0, 'The VNET did not confirm transport policy activation.');
	foreach ([
		['tcp', 40100, 17000, true, 3], ['udp', 40103, 17002, true, 4],
		['tcp', 40102, 17001, false, 1], ['udp', 40102, 17001, false, 2],
		['tcp', 40099, 17000, false, 0], ['udp', 40104, 17001, false, 0],
		['tcp', 40101, 16999, false, 0], ['udp', 40101, 17003, false, 0],
		['tcp', 1, 65535, true, 5], ['udp', 1, 65535, true, 6],
		['tcp', 42000, 17009, true, 7], ['udp', 42000, 17009, false, 0],
	] as [$proto, $srcPort, $dstPort, $pass, $rule]) {
		$before = rulePackets($router, $rule);
		exchange($lan, $wan, $proto, '192.0.2.2', $srcPort, $dstPort, $pass);
		$after = rulePackets($router, $rule);
		labAssert($after > $before, 'The expected native PF rule did not see the new flow.');
		printf("%s %d -> %d %s, PF @%d packets %d -> %d\n", $proto, $srcPort, $dstPort,
			$pass ? 'returned the reply' : 'denied with no WAN delivery', $rule, $before, $after);
	}
	foreach ([[[0], false], [[8, 0], true]] as [$types, $allowed]) {
		$policy->replace($policy->read()['revision'], [$common + ['action' => 'pass', 'protocol' => 'icmp', 'icmp_types' => $types]]);
		$checked = CommandOutput::read([...$cli, 'check'], 2048);
		labAssert($checked->exitCode === 0, 'FreeBSD rejected the ICMP type candidate.');
		$hash = json_decode($checked->stdout, true, flags: JSON_THROW_ON_ERROR)['candidate_sha256'];
		labAssert(CommandOutput::read([...$cli, 'apply', $hash], 2048)->exitCode === 0, 'Could not activate ICMP type selection.');
		labAssert(CommandOutput::read([JEXEC, $router, '/sbin/pfctl', '-F', 'states'])->exitCode === 0, 'Could not isolate the ICMP flow.');
		$before = rulePackets($router, $allowed ? 1 : 0);
		$reply = CommandOutput::read([JEXEC, $lan, '/sbin/ping', '-n', '-c', '1', '-W', '500', '-S', '192.0.2.2', WAN_PEER]);
		labAssert(($reply->exitCode === 0) === $allowed && rulePackets($router, $allowed ? 1 : 0) > $before,
			'The explicit ICMP type did not control the real echo exchange.');
		echo 'ICMP types ', implode(',', $types), $allowed ? ' returned an echo reply.' : ' blocked the echo request.', "\n";
	}
	$all = $common + ['action' => 'pass', 'protocol' => 'icmp', 'icmp_types' => range(0, 255)];
	$policy->replace($policy->read()['revision'], array_fill(0, 4, $all));
	$checked = CommandOutput::read([...$cli, 'check'], 2048);
	labAssert($checked->exitCode === 0, 'The full ICMP type range failed the native parser.');
	$hash = json_decode($checked->stdout, true, flags: JSON_THROW_ON_ERROR)['candidate_sha256'];
	labAssert(CommandOutput::read([...$cli, 'apply', $hash], 2048)->exitCode === 0, 'Could not activate the expanded filter.');
	$rules = CommandOutput::read([JEXEC, $router, '/sbin/pfctl', '-sr'], 1048576);
	labAssert($rules->exitCode === 0 && strlen($rules->stdout) > 65536 && substr_count($rules->stdout, ' icmp-type ') === 1024,
		'The native filter readback truncated selected ICMP types.');
	echo "All 256 ICMP types survived native readback in four ordered rules.\n";
} finally {
	foreach (array_diff(scandir($dir), ['.', '..']) as $name) {
		unlink($dir . '/' . $name);
	}
	rmdir($dir);
}
