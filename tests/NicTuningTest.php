<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Network\Nic\{DetectedTuning, NicFieldError, NicProfile, TuningControl, TuningRecommender, TuningValidator};

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

$checks = 0;
function verify(bool $result, string $message): void {
	global $checks;
	$checks++;
	if (!$result) {
		throw new RuntimeException($message);
	}
}

$detect = static fn(string $driver, array $controls): DetectedTuning => DetectedTuning::fromArray([
	'driver' => $driver, 'found' => true, 'iflib' => true, 'controls' => $controls, 'rxqs' => 2, 'txqs' => 2,
	'pci' => ['vendor' => '8086'], 'counters' => ['dropped' => 3], 'queue_cpus' => [0 => 0, 1 => 1],
]);
$all = ['fc' => '3', 'aim' => '1', 'tx_abdicate' => '0', 'queues' => '0', 'rxds' => '1024', 'txds' => '0'];
$ix = $detect('ix', $all);
$v = new TuningValidator(4);
$code = static fn(?NicFieldError $e): ?string => $e?->code;

verify(array_column(TuningControl::cases(), 'value') === ['fc','aim','tx_abdicate','queues','rxds','txds'], 'controls');
verify(TuningControl::Queues->mib() === 'iflib.override_nrxqs' && TuningControl::InterruptModeration->mib() === 'enable_aim', 'mib');
verify(TuningControl::FlowControl->apply() === 'live' && TuningControl::TxAbdicate->apply() === 'live', 'live');
verify(TuningControl::Queues->apply() === 'boot' && TuningControl::ReceiveDescriptors->needsReboot() && !TuningControl::FlowControl->needsReboot(), 'boot');
verify(array_map('strval', array_keys(TuningControl::FlowControl->choices('ix'))) === ['0','1','2','3'], 'fc choices');
verify(array_map('strval', array_keys(TuningControl::InterruptModeration->choices('ix'))) === ['0','1'], 'aim choices generic');
foreach (['em','igb','lem','igc'] as $d) {
	verify(array_map('strval', array_keys(TuningControl::InterruptModeration->choices($d))) === ['0','1','2'], "aim low latency $d");
}
verify(TuningControl::Queues->choices('em') === [], 'numeric has no choices');

foreach (['fc' => ['0','1','2','3'], 'tx_abdicate' => ['0','1'], 'aim' => ['0','1']] as $name => $good) {
	$c = TuningControl::from($name);
	foreach ($good as $g) {
		verify($v->validate($c, $g, $ix) === null, "$name=$g");
	}
	foreach (['4', '-1', 'on', '01x'] as $bad) {
		verify($code($v->validate($c, $bad, $ix)) === 'tuning_choice', "$name=$bad");
	}
}
verify($code($v->validate(TuningControl::InterruptModeration, '2', $ix)) === 'tuning_choice', 'aim 2 not on ix');
verify($v->validate(TuningControl::InterruptModeration, '2', $detect('igb', $all)) === null, 'aim 2 on igb');
verify($v->validate(TuningControl::Queues, '', $ix) === null, 'empty keeps default');
foreach (['1','4'] as $q) {
	verify($v->validate(TuningControl::Queues, $q, $ix) === null, "queues $q");
}
foreach (['0','5','-1','abc','1.5'] as $q) {
	verify($code($v->validate(TuningControl::Queues, $q, $ix)) === 'tuning_count', "queues $q");
}
verify((new TuningValidator(0))->validate(TuningControl::Queues, '1', $ix) === null, 'cpu count floor 1');
verify($code((new TuningValidator(0))->validate(TuningControl::Queues, '2', $ix)) === 'tuning_count', 'cpu 0 acts as 1');
verify(str_contains($v->validate(TuningControl::Queues, '9', $ix)->message, '1 to 4'), 'queue message');
foreach (['64','128','2048','16384'] as $d) {
	verify($v->validate(TuningControl::ReceiveDescriptors, $d, $ix) === null, "rxds $d");
}
foreach (['0','32','63','65','100','16385','32768','x'] as $d) {
	verify($code($v->validate(TuningControl::TransmitDescriptors, $d, $ix)) === 'tuning_descriptors', "txds $d");
}
verify($code($v->validate(TuningControl::FlowControl, '0', $detect('ix', []))) === 'tuning_unavailable', 'control missing on adapter');
verify($v->validate(TuningControl::FlowControl, '', $detect('ix', [])) === null, 'empty on missing control');

$rec = new TuningRecommender();
verify($rec->recommend($ix, NicProfile::Firewall) === ['fc' => '0', 'tx_abdicate' => '1'], 'firewall');
verify($rec->recommend($ix, NicProfile::Throughput) === ['fc' => '0', 'tx_abdicate' => '1', 'rxds' => '2048', 'txds' => '2048'], 'throughput');
verify($rec->recommend($ix, NicProfile::Latency) === ['fc' => '0'], 'latency generic');
verify($rec->recommend($detect('igb', $all), NicProfile::Latency) === ['fc' => '0', 'aim' => '2'], 'latency igb');
verify($rec->recommend($ix, NicProfile::Capture) === [], 'capture');
verify($rec->recommend($detect('em', ['fc' => '0']), NicProfile::Throughput) === ['fc' => '0'], 'limited to present controls');
verify($rec->recommend($detect('vtnet', []), NicProfile::Firewall) === [], 'no controls');
$diff = $rec->differences($ix, $rec->recommend($ix, NicProfile::Throughput));
verify($diff === ['fc' => ['current' => '3', 'recommended' => '0'], 'tx_abdicate' => ['current' => '0', 'recommended' => '1'],
	'rxds' => ['current' => '1024', 'recommended' => '2048'], 'txds' => ['current' => '0', 'recommended' => '2048']], 'differences');
verify($rec->differences($detect('ix', ['fc' => '0']), ['fc' => '0']) === [], 'no difference');

$threw = false;
try {
	new DetectedTuning('ix', true, true, ['nope' => '1'], 1, 1, [], [], []);
} catch (InvalidArgumentException) {
	$threw = true;
}
verify($threw, 'unknown detected control rejected');
verify(DetectedTuning::fromArray([])->driver === '' && !DetectedTuning::fromArray([])->found, 'empty detection');

echo "NicTuningTest passed ($checks checks)\n";
