<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Network\Diagnostics\PingDiagnostic;
use FreeSense\System\CommandOutput;
use FreeSense\Validation\InvalidField;
require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';

$calls = [];
$ping = new PingDiagnostic(static function (array $argv, int $max) use (&$calls): CommandOutput {
	$calls[] = [$argv,$max];
	return new CommandOutput(count($calls) === 1 ? 0 : 124,"reply\x1b\n");
});
$sources = ['ipv6'=>['lan'=>['address'=>'fe80::1%em0','device'=>'em0']]];
$good = $ping->run('fe80:0::2','ipv6',10,10,'lan',$sources);
if ($calls[0] !== [['/usr/bin/timeout','-k','1','96','/sbin/ping','-6','-n','-c','10','-i','10','-S','fe80::1%em0','fe80::2%em0'],8192]
	|| $good !== ['ok'=>true,'timed_out'=>false,'output'=>'reply']) throw new RuntimeException('Unexpected exact ping argv or output.');
if (!$ping->run('lab.example','ipv4',3,1,null,[])['timed_out'] || count($calls) !== 2) throw new RuntimeException('Missing timeout.');
foreach ([
	['host',['-c20','ipv4',3,1,null,[]]], ['host',['::1','ipv4',3,1,null,[]]],
	['source',['fe80::2','ipv6',3,1,null,[]]], ['source',['::1','ipv6',3,1,'lan',[]]],
	['host',['ff02::1','ipv6',3,1,null,[]]], ['count',['127.0.0.1','ipv4',11,1,null,[]]],
	['interval',['127.0.0.1','ipv4',1,0,null,[]]],
] as [$field,$values]) {
	try {
		$ping->run(...$values);
		throw new LogicException('Unexpected acceptance for '.$field);
	} catch (InvalidField $error) {
		if ($error->field !== $field) throw $error;
	}
}
if (count($calls) !== 2) throw new RuntimeException('An invalid ping launched a process.');
echo "Ping family, exact fixed argv, source binding, bounds and refusal passed.\n";
