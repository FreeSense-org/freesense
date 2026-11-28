<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Firewall\Diagnostics\StateReset;
use FreeSense\System\CommandOutput;
use FreeSense\Validation\InvalidField;
require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';

function expectReset(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

$calls = [];
$outcome = static fn(array $argv): CommandOutput|Throwable => new CommandOutput(0,'');
$reset = new StateReset(static function (array $argv, int $max) use (&$calls, &$outcome): CommandOutput {
	$calls[] = [$argv,$max];
	$result = $outcome($argv);
	if ($result instanceof Throwable) throw $result;
	return $result;
});
$flush = static fn(string $table): array => [['/usr/bin/timeout','-k','1','15','/sbin/pfctl','-F',$table],4096];

// The exact pfctl commands, in the pinned order, and nothing else.
expectReset($reset->reset(true,false) === ['states'=>true,'sources'=>null] && $calls === [$flush('states')], 'State table reset ran the wrong command.');
$calls = [];
expectReset($reset->reset(false,true) === ['states'=>null,'sources'=>true] && $calls === [$flush('Sources')], 'Source tracking reset ran the wrong command.');
$calls = [];
expectReset($reset->reset(true,true) === ['states'=>true,'sources'=>true] && $calls === [$flush('states'),$flush('Sources')], 'Both resets must run states first.');

// Nothing selected is a field error and never starts a process.
$calls = [];
try {
	$reset->reset(false,false);
	throw new LogicException('An empty selection was accepted.');
} catch (InvalidField $error) {
	expectReset($error->field === 'statetable' && $calls === [], 'An empty selection must name statetable without a process.');
}

// A failing flush is reported per table and does not stop the other one.
$outcome = static fn(array $argv): CommandOutput|Throwable => new CommandOutput(end($argv) === 'states' ? 1 : 0,'');
expectReset($reset->reset(true,true) === ['states'=>false,'sources'=>true], 'A failed state flush must not hide the source flush.');
$outcome = static fn(array $argv): CommandOutput|Throwable => new CommandOutput(124,'');
expectReset($reset->reset(true,false) === ['states'=>false,'sources'=>null], 'A timeout must count as failed.');
$outcome = static fn(array $argv): CommandOutput|Throwable => new RuntimeException('Cannot start system query.');
expectReset($reset->reset(false,true) === ['states'=>null,'sources'=>false], 'An unavailable pfctl must count as failed.');
echo "State reset exact pfctl commands, order, refusal and failure reporting passed.\n";
