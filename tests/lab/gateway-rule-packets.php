<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/** Deterministic echo identities for the private gateway-rule VNET topology. */
if (PHP_OS !== 'FreeBSD' || trim((string)shell_exec('/sbin/sysctl -n security.jail.jailed')) !== '1') exit(64);
$verb = $argv[1];
$ip4 = '203.0.113.7'; $ip6 = '[2001:db8:99::7]';
$weighted6 = in_array($verb,['serve6','probe6'],true);
if ($weighted6) {
	$ip6 = '[2001:db8:98::7]';
	$verb = $verb === 'serve6' ? 'serve' : 'probe';
}
if ($verb === 'serve') {
	$identity = $argv[2];
	if (!in_array($identity,['A','B'],true)) exit(64);
	$stream = $proto = [];
	foreach (['udp','tcp'] as $protocol) foreach (($weighted6 ? [$ip6] : [$ip4,$ip6]) as $ip) foreach ([5101,5102,5103,5104,5105,5106] as $port) {
		$flags = STREAM_SERVER_BIND | ($protocol === 'tcp' ? STREAM_SERVER_LISTEN : 0);
		$s = stream_socket_server("$protocol://$ip:$port",$code,$reason,$flags);
		if (!$s) throw new RuntimeException("Fixture listener unavailable for $protocol/$ip/$port.");
		$stream[(int)$s]=$s; $proto[(int)$s]=$protocol;
	}
	echo "ready\n"; flush();
	while (true) {
		$read = array_values($stream); $write = $except = null;
		if (stream_select($read,$write,$except,2) === false) exit(1);
		foreach ($read as $key) {
			$id = (int)$key;
			switch ($proto[$id]) {
				case 'udp':
					if (stream_socket_recvfrom($key,64,0,$from) !== false) stream_socket_sendto($key,$identity."\n",0,$from);
					break;
				case 'tcp':
					if ($c = stream_socket_accept($key,0)) { $stream[(int)$c]=$c; $proto[(int)$c]='client'; }
					break;
				default:
					if (fread($key,64) !== '' && !feof($key)) fwrite($key,$identity."\n");
					else { unset($stream[$id],$proto[$id]); fclose($key); }
			}
		}
	}
}
if (!in_array($verb,['probe','hold'],true)) exit(64);
[$protocol,$family,$port] = array_slice($argv,2,3);
if (!in_array($protocol,['tcp','udp'],true) || !in_array($family,['4','6'],true) || !in_array($port,['5101','5102','5103','5104','5105','5106'],true)) exit(64);
$ip = $family === '4' ? $ip4 : $ip6;
$source = $argv[5] ?? null;
if ($source !== null && ($family !== '4' || !in_array($source,array_map(static fn(int $n):string=>'192.0.2.'.$n,range(11,20)),true))) exit(64);
$context = stream_context_create($source === null ? [] : ['socket'=>['bindto'=>$source.':0']]);
$c = @stream_socket_client("$protocol://$ip:$port",$code,$reason,1,STREAM_CLIENT_CONNECT,$context);
if (!$c) { echo "none\n"; exit; }
stream_set_timeout($c,1);
for ($i=0;$i<($verb === 'hold' ? 2 : 1);++$i) {
	@fwrite($c,"probe\n");
	echo trim((string)fgets($c)) ?: 'none'; echo "\n"; flush();
	if ($verb === 'hold' && $i===0) {
		for ($n=0;$n<180 && !is_file('/tmp/gateway-rule-resume');++$n) usleep(250000);
	}
}
fclose($c);
