<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Network\Diagnostics\PortTestDiagnostic;
use FreeSense\System\CommandOutput;
use FreeSense\Validation\InvalidField;
require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';

function expectPort(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

$calls = [];
$reply = new CommandOutput(0,'');
$test = new PortTestDiagnostic(static function (array $argv, int $max) use (&$calls, &$reply): CommandOutput {
	$calls[] = [$argv,$max];
	if ($reply instanceof Throwable) throw $reply;
	return $reply;
});
$sources = ['ipv4'=>['lan/192.0.2.1'=>['address'=>'192.0.2.1','device'=>'em0']],
	'ipv6'=>['lan/fe80::1%em0'=>['address'=>'fe80::1%em0','device'=>'em0']]];

// Exact fixed argument vectors: connect only, then with remote text, source port and assigned source.
$result = $test->run('192.0.2.50',443,null,'ipv4',false,null,[]);
expectPort($calls[0] === [['/usr/bin/timeout','-k','1','13','/usr/bin/nc','-w','10','-4','-z','--','192.0.2.50','443'],4096]
	&& $result === ['ok'=>true,'timed_out'=>false,'oversized'=>false,'output'=>''], 'Unexpected connect-only argv or result.');
$reply = new CommandOutput(0,"SSH-2.0-test\x1b[31m\r\nsecond\x07 line\r\n");
$result = $test->run('Host.Example',22,40000,'ipv4',true,'lan/192.0.2.1',$sources);
expectPort($calls[1] === [['/usr/bin/timeout','-k','1','13','/usr/bin/nc','-w','10','-4','-p','40000','-s','192.0.2.1','--','Host.Example','22'],4096]
	&& $result === ['ok'=>true,'timed_out'=>false,'oversized'=>false,'output'=>"SSH-2.0-test[31m\nsecond line"], 'Unexpected text argv or cleaned output: '.json_encode($result));
$reply = new CommandOutput(0,"caf\xc3\xa9 \xff\xfe bad");
expectPort($test->run('192.0.2.50',80,null,'ipv4',true,null,[])['output'] === 'caf?? ?? bad', 'Invalid UTF-8 must be reduced to ASCII.');
json_encode($test->run('192.0.2.50',80,null,'ipv4',true,null,[]),JSON_THROW_ON_ERROR);
$reply = new CommandOutput(0,"banner\n");
$result = $test->run('fe80:0::2',25,null,'ipv6',true,'lan/fe80::1%em0',$sources);
expectPort(end($calls)[0] === ['/usr/bin/timeout','-k','1','13','/usr/bin/nc','-w','10','-6','--','fe80::2%em0','25']
	&& $result['output'] === 'banner', 'Link-local IPv6 must be scoped to the source device and pass no scoped -s.');
$result = $test->run('2001:db8::2',25,null,'ipv6',true,'lan/2001:db8::1',['ipv6'=>['lan/2001:db8::1'=>['address'=>'2001:db8::1','device'=>'em0']]]);
expectPort(end($calls)[0] === ['/usr/bin/timeout','-k','1','13','/usr/bin/nc','-w','10','-6','-s','2001:db8::1','--','2001:db8::2','25'],
	'A global IPv6 source must be bound with -s.');
// Without remote text nothing the server sent is returned.
$reply = new CommandOutput(0,'ignored');
expectPort($test->run('192.0.2.50',80,null,'ipv4',false,null,[])['output'] === '', 'Connect-only mode returned text.');

// Failure, timeout and oversized text are reported without raising.
foreach ([[1,false],[124,true]] as [$code,$timedOut]) {
	$reply = new CommandOutput($code,'');
	expectPort($test->run('192.0.2.50',80,null,'ipv4',false,null,[]) === ['ok'=>false,'timed_out'=>$timedOut,'oversized'=>false,'output'=>''], "Exit $code was misreported.");
}
$reply = new RuntimeException('System query output exceeded its limit.');
expectPort($test->run('192.0.2.50',80,null,'ipv4',true,null,[]) === ['ok'=>true,'timed_out'=>false,'oversized'=>true,'output'=>''], 'Oversized text must prove the connection.');
foreach ([[false,'exceeded its limit'],[true,'Cannot start system query.']] as [$text,$message]) {
	$reply = new RuntimeException('System query output exceeded its limit.');
	if ($message !== 'exceeded its limit') $reply = new RuntimeException($message);
	try {
		$test->run('192.0.2.50',80,null,'ipv4',$text,null,[]);
		throw new LogicException('A native failure was swallowed.');
	} catch (RuntimeException $error) {
		if ($error instanceof LogicException) throw $error;
	}
}
$reply = new CommandOutput(0,'');

// Refusals: no process may start for any of these.
$launched = count($calls);
foreach ([
	['host',['-c20',80,null,'ipv4',false,null,[]]], ['host',['--help',80,null,'ipv4',false,null,[]]], ['host',['a b',80,null,'ipv4',false,null,[]]],
	['host',['host;id',80,null,'ipv4',false,null,[]]], ['host',['::1',80,null,'ipv4',false,null,[]]], ['host',['192.0.2.1',80,null,'ipv6',false,null,[]]],
	['host',['224.0.0.251',80,null,'ipv4',false,null,[]]], ['host',['255.255.255.255',80,null,'ipv4',false,null,[]]], ['host',['0.0.0.0',80,null,'ipv4',false,null,[]]],
	['host',['ff02::1',80,null,'ipv6',false,null,[]]], ['host',['::',80,null,'ipv6',false,null,[]]],
	['source',['fe80::2',80,null,'ipv6',false,null,[]]], ['source',['192.0.2.50',80,null,'ipv4',false,'lan/192.0.2.99',$sources]],
	['source',['192.0.2.50',80,null,'ipv4',false,'lan/fe80::1%em0',$sources]], ['source',['2001:db8::2',80,null,'ipv6',false,'lan/192.0.2.1',$sources]],
	['port',['192.0.2.50',0,null,'ipv4',false,null,[]]], ['port',['192.0.2.50',65536,null,'ipv4',false,null,[]]],
	['srcport',['192.0.2.50',80,0,'ipv4',false,null,[]]], ['srcport',['192.0.2.50',80,65536,'ipv4',false,null,[]]],
	['family',['192.0.2.50',80,null,'any',false,null,[]]],
] as [$field,$values]) {
	try {
		$test->run(...$values);
		throw new LogicException('Unexpected acceptance for '.$field.': '.json_encode($values));
	} catch (InvalidField $error) {
		expectPort($error->field === $field,"Expected $field, got {$error->field} for ".json_encode($values));
	}
}
expectPort(count($calls) === $launched, 'A refused port test launched a process.');
echo "Test Port exact fixed argv, source binding, bounds, output cleaning and refusal passed.\n";
