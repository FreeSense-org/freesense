<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Network\Diagnostics\TracerouteDiagnostic;
use FreeSense\System\CommandOutput;
use FreeSense\Validation\InvalidField;
require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';

$calls = [];
$trace = new TracerouteDiagnostic(static function(array $argv,int $max) use (&$calls): CommandOutput {
	$calls[] = [$argv,$max];
	return new CommandOutput(count($calls) === 1 ? 0 : 124," 1 host\x1b\n");
});
$sources = ['ipv6'=>['lan'=>['address'=>'fe80::1%em0','device'=>'em0']]];
$result = $trace->run('fe80::2','ipv6',8,true,true,'lan',$sources);
if ($result !== ['ok'=>true,'timed_out'=>false,'output'=>'1 host'] ||
	$calls[0] !== [['/usr/bin/timeout','-k','1','56','/usr/sbin/traceroute6','-l','-s','fe80::1%em0','-I','-w','2','-m','8','fe80::2%em0'],32768]) {
	throw new RuntimeException('Unexpected scoped IPv6 command or result.');
}
if (!$trace->run('router.example','ipv4',1,false,false,null,[])['timed_out'] ||
	$calls[1][0] !== ['/usr/bin/timeout','-k','1','14','/usr/sbin/traceroute','-n','-w','2','-m','1','router.example']) {
	throw new RuntimeException('Unexpected IPv4 command or timeout.');
}
foreach ([
	 ['hops',['192.0.2.1','ipv4',65,false,false,null,[]]],
	 ['host',['-m64','ipv4',5,false,false,null,[]]],
	 ['host',['::1','ipv4',5,false,false,null,[]]],
	 ['source',['fe80::2','ipv6',5,false,false,null,[]]]
] as [$field,$values]) {
	try {
		$trace->run(...$values);
		throw new LogicException('Expected invalid '.$field);
	} catch (InvalidField $error) {
		if ($error->field !== $field) throw $error;
	}
}
if (count($calls)!==2) throw new RuntimeException('An invalid trace launched a process.');
echo "Traceroute family, exact bounded commands, timeout and source validation passed.\n";
