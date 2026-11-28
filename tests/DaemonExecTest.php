<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

/* Live check of the native launch helper: only descriptors 0, 1 and 2 survive, arguments and argv[0] arrive intact,
 * and unsafe invocations are refused with status 71. Skipped where the helper is not installed. */
const DAEMON_EXEC = '/usr/local/libexec/freesense-daemon-exec';
if (!is_executable(DAEMON_EXEC)) {
	echo 'Daemon exec test skipped: ' . DAEMON_EXEC . " is not installed here.\n";
	exit(0);
}

function execCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

/** @return array{0:int,1:string,2:string} status, stdout, stderr */
function launch(array $argv, array $descriptors): array {
	$process = proc_open($argv, $descriptors, $pipes, null, []);
	if ($process === false) throw new RuntimeException('Cannot start the helper.');
	$out = isset($pipes[1]) ? (string)stream_get_contents($pipes[1]) : '';
	$err = isset($pipes[2]) ? (string)stream_get_contents($pipes[2]) : '';
	foreach ($pipes as $pipe) fclose($pipe);
	return [proc_close($process), $out, $err];
}

$stdio = [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
$extra = $stdio + [3 => ['file', '/dev/null', 'r'], 4 => ['file', '/dev/null', 'w'], 5 => ['pipe', 'w'], 6 => ['pipe', 'r']];
// Probe descriptors by duplicating onto them: a closed descriptor makes the redirection fail.
$script = 'for fd in 0 1 2 3 4 5 6 7 8 9; do ( : >&$fd ) 2>/dev/null && echo "open $fd"; done; echo "argv0=$0 args=$#:$1:$2"';

// Descriptors 3..6 are open in the caller and gone in the service, which keeps 0, 1, 2 and its arguments.
[$status, $out] = launch([DAEMON_EXEC, '/bin/sh', '-c', $script, 'argv0-ignored', 'a b'], $extra);
execCheck($status === 0, "The service did not run (status $status).");
preg_match_all('/^open (\d)$/m', $out, $found);
execCheck($found[1] === ['0', '1', '2'], 'Descriptors that survived: ' . implode(',', $found[1]));
execCheck(str_contains($out, 'argv0=argv0-ignored args=1:a b:'), 'Arguments were altered: ' . trim($out));

// argv[0] of the service is the executable path.
[$status, $out] = launch([DAEMON_EXEC, '/bin/sh', '-c', 'echo "$0"', '/ignored'], $stdio);
execCheck($status === 0 && trim($out) === '/ignored', 'The service did not receive its arguments.');
[$status, $out] = launch([DAEMON_EXEC, '/usr/bin/env'], $stdio);
execCheck($status === 0, 'The executable did not run without arguments.');

// Unsafe invocations are refused before anything runs.
$refusal = "Cannot isolate descriptors for the native service.\n";
foreach ([[DAEMON_EXEC], [DAEMON_EXEC, 'bin/true'], [DAEMON_EXEC, ''], [DAEMON_EXEC, './true']] as $argv) {
	[$status, , $err] = launch($argv, $stdio);
	execCheck($status === 71 && $err === $refusal, 'An unsafe executable was not refused: ' . implode(' ', $argv));
}
[$status, , $err] = launch([DAEMON_EXEC, '/nonexistent/service'], $stdio);
execCheck($status === 71 && $err === $refusal, 'A missing executable was not refused.');
// A closed standard input (shell redirection, as proc_open cannot leave it unmapped).
$shell = proc_open(['/bin/sh', '-c', 'exec "$0" /usr/bin/true <&-', DAEMON_EXEC], [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, []);
execCheck($shell !== false, 'Cannot start the shell.');
$err = (string)stream_get_contents($pipes[2]);
fclose($pipes[1]);
fclose($pipes[2]);
execCheck(proc_close($shell) === 71 && $err === $refusal, 'A closed stdin was not refused.');
echo "Daemon exec checks passed.\n";
