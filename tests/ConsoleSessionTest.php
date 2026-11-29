<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// The administrator's login shell: console menu on sign-in, plain /bin/sh for commands, and what a session may do.
use FreeSense\Auth\Accounts\AccountOs;
use FreeSense\Console\ConsoleSession;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function check(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

// The shell of UID 0 is a file the System ships and its port installs.
$shell = dirname(__DIR__) . '/src' . AccountOs::CONSOLE_SHELL;
check(AccountOs::CONSOLE_SHELL === '/etc/rc.initial' && AccountOs::shellFor([], false, '0')[0] === AccountOs::CONSOLE_SHELL && is_file($shell),
	'the administrator shell ships with the System');
$source = (string)file_get_contents($shell);
check(str_starts_with($source, "#!/bin/sh\n") && str_ends_with($source, "\nexec /usr/local/sbin/freesense-console session\n"),
	'signing in opens the console menu');
$plist = dirname(__DIR__, 2) . '/freesense-system-ports/security/FreeSense-system/pkg-plist';
if (is_file($plist)) {
	check(str_contains((string)file_get_contents($plist), "\n@(root,wheel,0555) /etc/rc.initial\n"), 'the port installs it executable');
}

/** @return array{0: int, 1: string} */
function run(array $argv, string $input = ''): array {
	$process = proc_open($argv, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['redirect', 1]], $pipes);
	fwrite($pipes[0], $input);
	fclose($pipes[0]);
	$output = (string)stream_get_contents($pipes[1]);
	fclose($pipes[1]);
	return [proc_close($process), $output];
}

// What sshd runs for `ssh admin@host command`, scp and the sftp subsystem: <shell> -c <command>.
if (is_executable('/bin/sh')) {
	[$status, $output] = run(['/bin/sh', $shell, '-c', 'printf "%s|" "a b" $((2 + 3)); exit 7']);
	check($status === 7 && $output === 'a b|5|', 'a command runs in /bin/sh with its own exit status and no menu');
	[$status, $output] = run(['/bin/sh', $shell, '-c', 'cat'], "copied bytes\n");
	check($status === 0 && $output === "copied bytes\n", 'standard input and output pass through, as scp and sftp need');
	[$status, $output] = run(['/bin/sh', $shell, '-c', 'printf "%s" "$0 $1"', 'zero', 'one']);
	check($status === 0 && $output === 'zero one', 'further arguments reach the command');
}

$video = ConsoleSession::fromArgument('ttyv0');
$serial = ConsoleSession::fromArgument('ttyu0');
$remote = ConsoleSession::fromArgument('session');
check($video->device === '/dev/ttyv0' && $video->physical && $video->video && $serial->device === '/dev/cuau0' && $serial->physical && !$serial->video
	&& $remote->device === '/dev/tty' && !$remote->physical && !$remote->video, 'the three consoles');
check(ConsoleSession::fromArgument('ttyv1') === null && ConsoleSession::fromArgument('') === null, 'nothing else is a console');

// "Password protect the console menu" is for the consoles init starts. A signed-in session already authenticated.
check($video->menuProtectable(1) && $serial->menuProtectable(1) && !$video->menuProtectable(500) && !$remote->menuProtectable(1)
	&& !$remote->menuProtectable(500), 'who is asked for the menu password');

foreach (['3', 't', 'T', 'u', 'U'] as $choice) {
	check($video->refusal($choice) === null && $serial->refusal($choice) === null && $remote->refusal($choice) !== null, "physical only: $choice");
}
// The 1.2 menu over SSH: factory reset (4), update (13) and the administrator password (18) work there too.
foreach (['0', '1', '2', '4', '5', '8', '9', '13', '14', '15', '17', '18', 'n', 'b', 'status'] as $choice) {
	check($remote->refusal($choice) === null, "available in a session: $choice");
}
$all = array_fill(0, 19, true);
$all[10] = false;
$marked = $remote->available($all);
check(array_keys(array_filter($marked, static fn(bool $on): bool => !$on)) === [3, 10] && $video->available($all) === $all,
	'the menu marks what a session cannot do');

check($video->maintenanceCommand() === ['/usr/bin/login'] && $serial->maintenanceCommand() === ['/usr/bin/login']
	&& $remote->maintenanceCommand() === ['/bin/tcsh'], 'option 8');

// The console script takes these decisions from ConsoleSession.
$console = (string)file_get_contents(dirname(__DIR__) . '/src/usr/local/sbin/freesense-console');
foreach (['ConsoleSession::fromArgument($argv[1])', '$session->menuProtectable(posix_getppid())', '$session->refusal($line)',
	'$session->maintenanceCommand()', '$session->physical && $adminScreen->needsPassword()', '$requireTerminal();',
	"[ManagementPairing::SERVICE, 'restart']"] as $use) {
	check(str_contains($console, $use), "the console uses $use");
}

echo "ConsoleSessionTest passed\n";
