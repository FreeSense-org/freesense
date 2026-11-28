<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\System\LocalAdministrator;
use FreeSense\System\PrivateServiceState;
use FreeSense\System\SupervisedDaemon;

require dirname(__DIR__, 2) . '/src/usr/local/FreeSense/autoload.php';
LocalAdministrator::requireFreeBsd();
$directory = rtrim(sys_get_temp_dir(), '/') . '/fs-supervisor-' . bin2hex(random_bytes(8));
$state = new PrivateServiceState($directory);
$owned = new SupervisedDaemon($state, '/bin/sleep', ['30']);
$other = new SupervisedDaemon($state, '/bin/sleep', ['29']);
try {
	$owned->start(static fn (int $pid): bool => $pid > 0);
	$original = $owned->pid();
	$refused = false;
	try {
		$other->stop();
	} catch (RuntimeException) {
		$refused = true;
	}
	if (!$refused || $original === null || $owned->pid() !== $original) {
		throw new RuntimeException('A different argument vector must refuse ownership and leave the child running.');
	}
	$owned->stop();
	file_put_contents($directory . '/child.pid', getmypid() . "\n");
	if ($owned->pid() !== null) {
		throw new RuntimeException('An unlocked stale PID record identified a running service.');
	}
	$owned->stop();
	echo "The approved child stopped. A foreign argument vector and an unlocked PID file could not signal a process.\n";
} finally {
	$owned->stop();
	$file = $directory . '/child.pid';
	if (file_exists($file)) {
		unlink($file);
	}
	rmdir($directory);
}
