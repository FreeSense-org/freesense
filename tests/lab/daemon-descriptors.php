<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\System\{CommandOutput, LocalAdministrator, PrivateServiceState, SupervisedDaemon};

require ($argv[1] ?? dirname(__DIR__, 2) . '/src/usr/local') . '/FreeSense/autoload.php';
LocalAdministrator::requireFreeBsd();
$cases = ['', 'two words', "quotes'\"", 'bang!', 'dollar$', 'semi;', '-leading', "tab\tvalue", '*',
	"a\\b", "line\nnext", 'ø', '', 'end'];
if (($argv[2] ?? '') === 'worker') {
	$directory = $argv[3];
	if (array_slice($argv, 4) !== $cases || stream_socket_get_name(STDIN, false) !== $directory . '/listen') {
		exit(1);
	}
	$client = stream_socket_accept(STDIN, 5);
	if (!$client || fread($client, 4) !== "\0AB\n" || fwrite($client, "ACK\0\n") !== 5) {
		exit(1);
	}
	fclose($client);
	fwrite(STDOUT, "\xFF\0CAP\x00\r\n\xFE");
	fflush(STDOUT);
	for ($attempt = 0; $attempt < 120 && !file_exists($directory . '/finish'); ++$attempt) {
		usleep(50000);
	}
	exit;
}

$prefix = $argv[1] ?? dirname(__DIR__, 2) . '/src/usr/local';
$directory = realpath(sys_get_temp_dir()) . '/fs-descriptors-' . bin2hex(random_bytes(8));
$state = new PrivateServiceState($directory);
$marker = $directory . '/extra-fd';
$binary = realpath(PHP_BINARY);
$arguments = [__FILE__, $prefix, 'worker', $directory, ...$cases];
try {
	$listener = stream_socket_server('unix://' . $directory . '/listen');
	$management = stream_socket_server('tcp://127.0.0.1:0');
	$endpoint = stream_socket_get_name($management, false);
	$request = stream_socket_client('tcp://' . $endpoint, timeout: 3);
	$accepted = stream_socket_accept($management, 3);
	$output = fopen($directory . '/output', 'xb');
	$sample = fopen($marker, 'xb');
	if (!$listener || !$management || !$request || !$accepted || !$output || !$sample) {
		throw new RuntimeException('Could not open the descriptor fixture.');
	}
	$command = SupervisedDaemon::isolatedArguments(['/usr/sbin/daemon', '-p', $directory . '/child.pid',
		'-P', $directory . '/supervisor.pid', '-m', '0', $binary, ...$arguments]);
	$process = proc_open($command, [0 => $listener, 1 => $output, 2 => ['file', '/dev/null', 'w'],
		5 => $management, 17 => $sample, 35 => $accepted], $pipes, $directory);
	if (!is_resource($process) || proc_close($process) !== 0) {
		throw new RuntimeException('The native descriptor fixture did not start.');
	}
	fclose($output);
	fclose($sample);
	$client = stream_socket_client('unix://' . $directory . '/listen', timeout: 3);
	stream_set_timeout($client, 3);
	if (fwrite($client, "\0AB\n") !== 4 || stream_get_contents($client, 5) !== "ACK\0\n") {
		throw new RuntimeException('Descriptor zero lost its listening socket or changed the delivered arguments.');
	}
	fclose($client);
	$pid = trim(file_get_contents($directory . '/child.pid'));
	$parent = trim(file_get_contents($directory . '/supervisor.pid'));
	if (!preg_match('/\A[1-9][0-9]*\z/', $pid) || !preg_match('/\A[1-9][0-9]*\z/', $parent)) {
		throw new RuntimeException('Could not identify both supervised processes.');
	}
	foreach ([$parent => '/usr/sbin/daemon', $pid => $binary] as $nativePid => $executable) {
		$image = CommandOutput::read(['/usr/bin/procstat', '-b', (string)$nativePid], 4096);
		if ($image->exitCode !== 0 || !str_ends_with(trim($image->stdout), $executable)) {
			throw new RuntimeException('The descriptor fixture executable differs.');
		}
		$fds = CommandOutput::read(['/usr/bin/procstat', '-f', (string)$nativePid], 65536);
		if ($fds->exitCode !== 0 || !preg_match('/^\s*' . $nativePid . '\s+/m', $fds->stdout)
			|| str_contains($fds->stdout, $marker) || str_contains($fds->stdout, $endpoint)) {
			throw new RuntimeException('The native supervisor or child inherited an unapproved descriptor.');
		}
	}
	if (file_get_contents($directory . '/output') !== "\xFF\0CAP\x00\r\n\xFE") {
		throw new RuntimeException('Descriptor one changed the binary output.');
	}
	echo "Supervisor and child rejected extra FDs, preserved listening stdin, binary stdout and all argument bytes.\n";
} finally {
	touch($directory . '/finish');
	for ($attempt = 0; $attempt < 120; ++$attempt) {
		clearstatcache();
		if (!file_exists($directory . '/supervisor.pid') && !file_exists($directory . '/child.pid')) break;
		usleep(50000);
	}
	foreach (['child.pid', 'supervisor.pid', 'finish', 'extra-fd', 'output', 'listen'] as $file) {
		if (file_exists($directory . '/' . $file) || is_link($directory . '/' . $file)) {
			unlink($directory . '/' . $file);
		}
	}
	rmdir($directory);
}
