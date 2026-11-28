<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Measure the original peer seen by the receiving application in the isolated VNET. */
if (!in_array($argc,[7,8],true) || PHP_OS !== 'FreeBSD') exit(64);
[, $role, $proto, $src, $sport, $dport, $expected] = $argv;
$jail = $role === 'server' ? 'wan' : 'lan';
if (!preg_match('/\Afspt_[A-Za-z0-9]{8}_' . $jail . '\z/', (string)gethostname()) || !in_array($role, ['server','client'], true)
	|| !in_array($src, ['192.0.2.2','192.0.2.3'], true) || !in_array($proto, ['tcp','udp'], true)
	|| !ctype_digit($sport) || (int)$sport < 500 || (int)$sport > 1023 || !ctype_digit($dport)
	|| (int)$dport < 28510 || (int)$dport > 28515 || !in_array($expected, ['original','preserve','remap'], true)) exit(64);
$destination = $argv[7] ?? '198.51.100.2';
if (!in_array($destination,['198.51.100.2','198.51.100.3'],true)) exit(64);
$target = "$proto://$destination:$dport";
$request = "$src:$sport $proto $dport\n";
if ($role === 'server') {
	$server = stream_socket_server($target, $errno, $detail, STREAM_SERVER_BIND | ($proto === 'tcp' ? STREAM_SERVER_LISTEN : 0));
	if (!$server) exit(1);
	echo "ready\n";
	fflush(STDOUT);
	$read=[$server]; $write=$except=null;
	if (stream_select($read,$write,$except,4) !== 1) exit(2);
	if ($proto === 'tcp') {
		$stream = stream_socket_accept($server,1,$peer);
		if (!$stream) exit(1);
		stream_set_timeout($stream,2);
		$data = fgets($stream,128);
	} else {
		$data = stream_socket_recvfrom($server,128,0,$peer);
	}
	if ($data !== $request) exit(1);
	$reply = "$peer\n";
	$n = $proto === 'tcp' ? fwrite($stream,$reply) : stream_socket_sendto($server,$reply,0,$peer);
	exit($n === strlen($reply) ? 0 : 1);
}
$context = stream_context_create(['socket'=>['bindto'=>"$src:$sport"]]);
$stream = stream_socket_client($target,$errno,$detail,2,STREAM_CLIENT_CONNECT,$context);
if (!$stream || stream_socket_get_name($stream,true) !== "$destination:$dport") exit(1);
stream_set_timeout($stream,2);
if (fwrite($stream,$request) !== strlen($request)) exit(1);
$reply = fgets($stream,128);
if (!$reply || !preg_match('/\A([0-9.]+):([0-9]+)\n\z/', $reply,$matches)) exit(1);
[, $observed, $port] = $matches;
if ($observed !== ($expected === 'original' ? $src : '198.51.100.1')
	|| ($expected === 'remap' ? (int)$port < 1024 || (int)$port > 65535 : $port !== $sport)) exit(1);
echo "$proto $src:$sport -> $destination:$dport observed $observed:$port ($expected)\n";
