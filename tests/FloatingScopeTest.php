<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Firewall\FloatingScope;
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

$group = 'group:' . str_repeat('a', 32);
$roles = ['lan' => 'em0', 'wan' => 'em1'];
$members = [$group => ['wan' => 'em1', 'lan' => 'em0']];
foreach ([
	[[], [], ['']],
	[['wan', $group], $members, [' on em1', ' on em0']],
	[[$group], [$group => []], []],
	[['lan', $group], [$group => []], [' on em0']],
] as [$select, $groups, $expected]) {
	$scope = FloatingScope::fromFields(['interfaces' => $select]);
	if ($scope->bindings($roles, $groups) !== $expected || $scope->direction !== 'any' || $scope->quick) {
		throw new RuntimeException('Incorrect selected interfaces or default flags.');
	}
}
foreach ([
	[['interfaces' => ['missing']], []], [['interfaces' => ['lan', 'lan']], []],
	[['direction' => 'both'], []], [['quick' => 'true'], []], [['interfaces' => null], []],
	[['interfaces' => [$group]], []], [['interfaces' => [$group]], [$group => ['wan' => 'em2']]],
	[['interfaces' => [$group]], [$group => false]], [['interfaces' => ['opt1']], []],
] as [$record, $groups]) {
	try {
		FloatingScope::fromFields($record)->bindings($roles, $groups);
	} catch (InvalidArgumentException) {
		continue;
	}
	throw new RuntimeException('Accepted malformed or stale selection.');
}
echo "Floating scope defaults, ordering, overlap, empty groups and input refusals passed.\n";
