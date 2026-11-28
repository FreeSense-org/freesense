<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\System\ProgramAvailability;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function programCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

$seen = [];
$present = ['/root/usr/local/sbin/smartctl' => true];
$programs = new ProgramAvailability(static function (string $path) use (&$seen, $present): bool {
	$seen[] = $path;
	return isset($present[$path]);
}, '/root');
programCheck($programs->installed('smartctl') && !$programs->installed('sshguard'), 'Installed state must follow the probe below the root.');
programCheck($seen === ['/root/usr/local/sbin/smartctl', '/root/usr/local/sbin/sshguard'], 'Paths must be probed below the root.');
programCheck($programs->missing(['smartctl']) === [], 'An installed program needs no notice.');

$notices = $programs->missing(['sshguard', 'sshguard-pf', 'scponly', 'scponlyc']);
programCheck(array_column($notices, 'package') === ['security/sshguard', 'shells/scponly'], 'One notice per missing package, in order.');
programCheck(str_starts_with($notices[0]['message'], ProgramAvailability::NOTICE . ' (security/sshguard).')
	&& str_contains($notices[0]['message'], 'not enforced'), 'The notice names the package and the effect.');

try {
	$programs->missing(['nonsense']);
	programCheck(false, 'An unknown feature must be refused.');
} catch (InvalidArgumentException) {
}

$allow = ProgramAvailability::allowList();
programCheck(count($allow) === count(ProgramAvailability::PROGRAMS), 'Every program is on the allow-list.');
foreach ($allow as $path => $reason) {
	programCheck(str_starts_with($path, '/') && !str_contains($path, '..') && $reason !== '', "Allow-list entry $path must be absolute with a reason.");
}
// P1 programs must never be excused: the image has to ship them (B1 to B4).
foreach (['/usr/local/sbin/kea-dhcp4', '/usr/local/bin/dpinger', '/usr/local/sbin/radvd', '/usr/sbin/local-unbound', '/usr/local/sbin/pkg-static'] as $p1) {
	programCheck(!isset($allow[$p1]), "$p1 must not be on the allow-list.");
}
echo "ProgramAvailabilityTest OK\n";
