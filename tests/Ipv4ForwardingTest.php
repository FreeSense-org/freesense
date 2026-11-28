<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Network\Routing\IpForwarding;
use FreeSense\System\CommandOutput;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/FakeSystemFacts.php';

$calls = [];
$facts = new FakeSystemFacts(['net.inet.ip.forwarding' => '0']);
$writeFails = false;
$stuck = false;
$control = new IpForwarding(static function (array $args) use ($facts, &$calls, &$writeFails, &$stuck): CommandOutput {
	$calls[] = $args;
	if (!in_array($args, [['/sbin/sysctl', 'net.inet.ip.forwarding=0'], ['/sbin/sysctl', 'net.inet.ip.forwarding=1']], true)) {
		throw new LogicException('Unexpected native query or change.');
	}
	if (!$stuck && !$writeFails) {
		$facts->values['net.inet.ip.forwarding'] = substr($args[1], -1);
	}
	return new CommandOutput($writeFails ? 1 : 0, '');
}, 4, $facts);
$control->set(true);
$control->set(true);
if (count($calls) !== 1 || !$control->enabled()) {
	throw new RuntimeException('A repeated start should verify the switch without issuing another write.');
}
$control->set(false);
if ($control->enabled()) {
	throw new RuntimeException('The stop operation left forwarding enabled.');
}
foreach (['writeFails', 'stuck', 'malformed'] as $mode) {
	$writeFails = $mode === 'writeFails';
	$stuck = $mode === 'stuck';
	$facts->values['net.inet.ip.forwarding'] = $mode === 'malformed' ? '?' : '0';
	try {
		$control->set(true);
	} catch (RuntimeException) {
		continue;
	}
	throw new LogicException('Unexpected acceptance of a failed routing change.');
}
// A forwarding switch the kernel does not report is an error, never a guess.
unset($facts->values['net.inet.ip.forwarding']);
$writesBefore = count($calls);
try {
	$control->set(true);
	throw new LogicException('A missing forwarding state was accepted.');
} catch (RuntimeException) {
	if (count($calls) !== $writesBefore) {
		throw new RuntimeException('A missing forwarding state must not lead to a write.');
	}
}
echo "IPv4 routing sysctl, idempotence, failed writes and readback verified.\n";
