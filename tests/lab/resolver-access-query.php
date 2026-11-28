<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
if ($argc !== 7) exit(64);
[, $server, $client, $name, $recursive, $expected, $answer] = $argv;
$endpoint = static fn(string $ip): string => str_contains($ip,':') ? "[$ip]" : $ip;
$context = stream_context_create(['socket'=>['bindto'=>$endpoint($client).':0']]);
$socket = stream_socket_client('udp://'.$endpoint($server).':53',$errno,$error,2,STREAM_CLIENT_CONNECT,$context);
if (!$socket) throw new RuntimeException('Could not bind the isolated DNS test client.');
stream_set_timeout($socket,0,450000);
$id = random_int(1,65535);
$labels = implode('',array_map(fn($s)=>chr(strlen($s)).$s,explode('.',$name)))."\0";
fwrite($socket,pack('nnnnnn',$id,$recursive === 'rd'?0x100:0,1,0,0,0).$labels.pack('nn',1,1));
$response = fread($socket,4096);
if ($expected === 'drop') {
	if (($response === '' || $response === false) && stream_get_meta_data($socket)['timed_out']) {
		echo "PASS $client $name dropped\n"; exit;
	}
	throw new RuntimeException('Expected a dropped DNS request.');
}
if (!is_string($response) || strlen($response)<12) throw new RuntimeException("No response for $client querying $name.");
$header = unpack('nid/nflags/nquestions/nanswers',$response);
$rcode = $header['flags'] & 15;
if ($header['id'] !== $id || !($header['flags'] & 0x8000) || $rcode !== (int)$expected
	|| ($answer !== '-' && (!$header['answers'] || !str_ends_with($response,inet_pton($answer))))) {
	throw new RuntimeException("Unexpected DNS reply for $client $name ($rcode, ".$header['answers']." answers).");
}
echo "PASS $client $name $recursive rcode=$rcode answers=".$header['answers']."\n";

