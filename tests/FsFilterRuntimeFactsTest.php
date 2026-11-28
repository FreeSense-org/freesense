<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Firewall\Activation\FsFilterRuntime;

/* The kernel reads of FsFilterRuntime (status, anchors, Ethernet rules) come from the native PF facts; no pfctl is started. */
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/FakePfFacts.php';

function checkRuntime(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

const SUM = '0x27641d3e3a32ed444b82a8aca33e42af';

function runtimeWith(FakePfFacts $facts): FsFilterRuntime {
	return new FsFilterRuntime(facts: $facts);
}

/** Call a private method of the runtime. */
function privately(FsFilterRuntime $runtime, string $method, mixed ...$args): mixed {
	return (new ReflectionMethod($runtime, $method))->invoke($runtime, ...$args);
}

function refusal(callable $call): ?Throwable {
	try {
		$call();
	} catch (Throwable $e) {
		return $e;
	}
	return null;
}

$facts = new FakePfFacts();
$facts->status = ['running' => true, 'checksum' => SUM, 'states' => 12];
$runtime = runtimeWith($facts);
checkRuntime(privately($runtime, 'status') === ['enabled' => true, 'checksum' => SUM], 'Enabled status');
$facts->status = ['running' => false, 'checksum' => SUM, 'states' => 0];
checkRuntime(privately($runtime, 'status') === ['enabled' => false, 'checksum' => SUM], 'Disabled status without states');
checkRuntime($facts->asked === ['pfStatus', 'pfStatus'], 'Status reads only the native status: ' . json_encode($facts->asked));

$facts->status = ['running' => false, 'checksum' => SUM, 'states' => 3];
$e = refusal(fn() => privately($runtime, 'status'));
checkRuntime($e instanceof DomainException && $e->getMessage() === 'Cannot bootstrap disabled PF with existing states.', 'Disabled PF with states');

foreach ([
	'no checksum' => ['running' => true, 'states' => 0],
	'short checksum' => ['running' => true, 'checksum' => '0x27641d3e', 'states' => 0],
	'long checksum' => ['running' => true, 'checksum' => SUM . '0', 'states' => 0],
	'upper-case checksum' => ['running' => true, 'checksum' => strtoupper(SUM), 'states' => 0],
	'no prefix' => ['running' => true, 'checksum' => substr(SUM, 2) . '00', 'states' => 0],
	'non-hex checksum' => ['running' => true, 'checksum' => '0x' . str_repeat('g', 32), 'states' => 0],
	'trailing newline' => ['running' => true, 'checksum' => SUM . "\n", 'states' => 0],
	'checksum not a string' => ['running' => true, 'checksum' => 5, 'states' => 0],
	'no state' => ['running' => true, 'checksum' => SUM],
	'text states' => ['running' => true, 'checksum' => SUM, 'states' => '0'],
	'negative states' => ['running' => true, 'checksum' => SUM, 'states' => -1],
	'running not bool' => ['running' => 'yes', 'checksum' => SUM, 'states' => 0],
	'no running' => ['checksum' => SUM, 'states' => 0],
] as $label => $status) {
	$facts->status = $status;
	$e = refusal(fn() => privately($runtime, 'status'));
	checkRuntime($e instanceof RuntimeException && $e->getMessage() === 'Unrecognized native PF status.', "Unrecognized status ($label)");
}
$facts->status = ['running' => true, 'checksum' => SUM, 'states' => 0];
$facts->fail = true;
checkRuntime(refusal(fn() => privately($runtime, 'status')) instanceof RuntimeException, 'A failing status query refuses');
$facts->fail = false;

/* Anchors and Ethernet rules in the main ruleset are refused before anything else is read. */
$message = 'Cannot own PF while external anchors, tables, Ethernet or queue rules exist.';
foreach (['anchors' => ['x'], 'ethernet' => [['number' => 0, 'action' => 'pass', 'direction' => 'any']]] as $field => $rows) {
	$other = new FakePfFacts();
	$other->$field = $rows;
	$e = refusal(fn() => privately(runtimeWith($other), 'readback', true));
	checkRuntime($e instanceof DomainException && $e->getMessage() === $message, "Refused with $field");
	checkRuntime($other->asked === ($field === 'anchors' ? ['pfAnchors'] : ['pfAnchors', 'pfEthernet']), "Only the PF facts are read for $field: " . json_encode($other->asked));
}
$other = new FakePfFacts();
$other->fail = true;
checkRuntime(refusal(fn() => privately(runtimeWith($other), 'readback', false)) instanceof RuntimeException, 'A failing anchor query refuses');

echo "FsFilterRuntime native fact tests passed.\n";
