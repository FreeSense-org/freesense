<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Dhcp\ServerService;
use FreeSense\System\PrivateServiceState;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
$directory = realpath(sys_get_temp_dir()) . '/fs-service-state-' . bin2hex(random_bytes(8));
$state = new PrivateServiceState($directory);
try {
	$server = new ServerService($state);
	if ($state->exclusive($server->running(...))) {
		throw new RuntimeException('A new DHCP service reported a live instance.');
	}
	$state->exclusive($server->stop(...));
	$child = $state->exclusive(static function () use (&$pipes) {
		return proc_open([PHP_BINARY, '-r', 'echo "ready\\n"; fgets(STDIN);'],
			[0 => ['pipe', 'r'], 1 => ['pipe', 'w']], $pipes);
	});
	try {
		if (!is_resource($child) || fgets($pipes[1]) !== "ready\n") {
			throw new RuntimeException('Could not test the shared service lock.');
		}
		$lock = fopen($directory . '/service.lock', 'ce');
		try {
			if (!flock($lock, LOCK_EX | LOCK_NB)) {
				throw new RuntimeException('A native child retained the service lock after exec.');
			}
		} finally {
			fclose($lock);
		}
	} finally {
		fclose($pipes[0]);
		fclose($pipes[1]);
		proc_close($child);
	}
	chmod($directory, 0777);
	clearstatcache();
	try {
		new PrivateServiceState($directory);
		throw new LogicException('A writable service directory was accepted.');
	} catch (RuntimeException) {}
	echo "Private native service state, DHCP stopped status and close-on-exec lock passed.\n";
} finally {
	chmod($directory, 0700);
	unlink($directory . '/service.lock');
	rmdir($directory);
}
