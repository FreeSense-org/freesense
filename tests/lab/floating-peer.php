<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
if (!preg_match('/\Afspt_[a-zA-Z0-9]{8}_(lan|wan|router)\z/', (string)gethostname())) {
	exit(64);
}
[$program,$mode,$protocol,$source,$destination,$sourcePort,$name,$io] = $argv;
$endpoint = static fn(string $ip, string $p): string => str_contains($ip, ':') ? "[$ip]:$p" : "$ip:$p";
$target = "$protocol://" . $endpoint($destination,'31004');
if ($mode === 'server') {
	$fd = stream_socket_server($target,$err,$detail,STREAM_SERVER_BIND|($protocol==='tcp'?STREAM_SERVER_LISTEN:0));
	if (!$fd || !touch("$io/$name.ready")) { exit(10); }
	$end=hrtime(true)+150_000_000_000;
	while (hrtime(true)<$end && !file_exists("$io/stop")) {
		$read=[$fd]; $write=$except=null;
		if (stream_select($read,$write,$except,0,100000) !== 1) { continue; }
		if ($protocol==='tcp') {
			$client=stream_socket_accept($fd,1,$peer);
			if (!$client) { continue; }
			stream_set_timeout($client,1);
			$line=fgets($client,128);
			if (is_string($line)) { fwrite($client,$line); }
			fclose($client);
		} else {
			$line=stream_socket_recvfrom($fd,128,0,$peer);
			if (is_string($line)) { stream_socket_sendto($fd,$line,0,$peer); }
		}
		if (is_string($line)) { file_put_contents("$io/delivered.txt",trim($line)." $peer ".sprintf('%.6f', microtime(true))."\n",FILE_APPEND|LOCK_EX); }
	}
	exit(0);
}
$ctx=stream_context_create(['socket'=>['bindto'=>$endpoint($source,$sourcePort)]]);
$fd=@stream_socket_client($target,$err,$detail,1,STREAM_CLIENT_CONNECT,$ctx);
if (!$fd) { exit($protocol==='tcp' ? match($err){60=>3,61=>5,13=>4,default=>10}:10); }
stream_set_timeout($fd,0,450000); $message="$name\n";
if (@fwrite($fd,$message)!==strlen($message)) {
	exit(str_contains(error_get_last()['message'] ?? '', 'errno=13 ') ? 4 : 10);
}
$answer=@fgets($fd,128);
exit($answer===$message?0:($answer===false?(stream_get_meta_data($fd)['timed_out']?3:6):10));
