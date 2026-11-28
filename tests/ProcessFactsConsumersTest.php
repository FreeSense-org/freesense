<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Dhcp\KeaProcess;
use FreeSense\Network\MdnsSockets;
use FreeSense\System\PrivateServiceState;
use FreeSense\System\ProcessLookup;
use FreeSense\System\RestartingProcess;
use FreeSense\System\SupervisedDaemon;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/FakeProcessFacts.php';
require __DIR__ . '/FakeSocketFacts.php';

function checkProcess(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

function refusedProcess(Closure $call, string $what): void {
	try {
		$call();
	} catch (RuntimeException) {
		return;
	}
	throw new RuntimeException("$what must be refused.");
}

// 1. Selection: exact name, user, parent and the joined-arguments pattern.
$facts = new FakeProcessFacts();
$facts->process(10, 'daemon', ['args' => ['daemon: obs[11]'], 'ppid' => 1])->process(11, 'php', ['ppid' => 10, 'user' => 'fsra', 'args' => ['/usr/local/bin/php', 'x']]);
$lookup = new ProcessLookup($facts);
checkProcess(array_column($lookup->find(['comm' => 'php']), 'pid') === [11] && $lookup->find(['comm' => 'ph']) === [] && $lookup->find(['comm' => 'php', 'user' => 'root']) === []
	&& array_column($lookup->find(['ppid' => 10]), 'pid') === [11], 'Name, user and parent filters must be exact.');
checkProcess(array_column($lookup->find(['args' => '/^daemon: obs(\[|\z)/']), 'pid') === [10] && $lookup->find(['args' => '/^daemon: ob(\[|\z)/']) === []
	&& array_column($lookup->find(['args' => '/php x\z/']), 'pid') === [11], 'The argument pattern must apply to the joined arguments.');
checkProcess($lookup->process(11)['user'] === 'fsra' && $lookup->process(99) === null, 'A process is found by pid.');

// 2. pgrep -L -F: the pidfile must exist, be locked and name a matching process.
$facts->pidfiles['/var/run/a.pid'] = ['pid' => 11, 'locked' => true, 'uid' => 0];
$facts->pidfiles['/var/run/b.pid'] = ['pid' => 11, 'locked' => false, 'uid' => 0];
$facts->pidfiles['/var/run/c.pid'] = ['pid' => 0, 'locked' => true, 'uid' => 0];
checkProcess($lookup->locked('/var/run/a.pid', ['comm' => 'php'])['pid'] === 11 && $lookup->locked('/var/run/a.pid', ['comm' => 'sh']) === null
	&& $lookup->locked('/var/run/b.pid') === null && $lookup->locked('/var/run/c.pid') === null && $lookup->locked('/var/run/none.pid') === null,
		'Only a locked pidfile of a matching process identifies a process.');
checkProcess($lookup->holder('/var/run/b.pid', 'foreign') === null && $lookup->holder('/var/run/none.pid', 'foreign') === null,
	'An unlocked or missing record is a stopped service.');
refusedProcess(static fn() => $lookup->holder('/var/run/a.pid', 'foreign', ['comm' => 'sh']), 'A locked record of another process');
$facts->fail = true;
refusedProcess(static fn() => $lookup->process(11), 'A failed kernel query');
$facts->fail = false;

// 3. SupervisedDaemon identity: name, user, executable and arguments.
$directory = rtrim(sys_get_temp_dir(), '/') . '/fs-processfacts-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
try {
	$pidfile = $directory . '/child.pid';
	$daemon = static fn(FakeProcessFacts $f, ?string $user = null, ?string $title = null, ?string $drop = null) => new SupervisedDaemon(new PrivateServiceState($directory),
		'/usr/local/sbin/svc', ['-f', 'x'], $user, $title, $drop, $f);
	$state = new FakeProcessFacts();
	checkProcess($daemon($state)->pid() === null, 'No PID record means no process.');
	file_put_contents($pidfile, "20\n");
	chmod($pidfile, 0600);
	$state->pidfiles[$pidfile] = ['pid' => 20, 'locked' => false, 'uid' => 0];
	checkProcess($daemon($state)->pid() === null, 'An unlocked record means no process.');
	$state->pidfiles[$pidfile] = ['pid' => 20, 'locked' => true, 'uid' => 0];
	refusedProcess(static fn() => $daemon($state)->pid(), 'A locked record without a process');
	$good = ['path' => '/usr/local/sbin/svc', 'args' => ['/usr/local/sbin/svc', '-f', 'x'], 'user' => 'svc'];
	$state->process(20, 'svc', $good);
	checkProcess($daemon($state)->pid() === 20 && $daemon($state, 'svc')->pid() === 20, 'The managed process is recognised.');
	refusedProcess(static fn() => $daemon($state, 'other')->pid(), 'A process of another user');
	$state->processes = [];
	$state->process(20, 'svc', ['path' => '/tmp/svc'] + $good);
	refusedProcess(static fn() => $daemon($state)->pid(), 'A different executable');
	$state->processes = [];
	$state->process(20, 'svc', ['args' => ['/usr/local/sbin/svc', '-f', 'y']] + $good);
	refusedProcess(static fn() => $daemon($state)->pid(), 'Different arguments');
	// An owner may declare another vector of the same service (radvd with and without -d) so it can stop that launch.
	$alternate = new SupervisedDaemon(new PrivateServiceState($directory), '/usr/local/sbin/svc', ['-f', 'x'], facts: $state, alternateArguments: [['-f', 'y']]);
	checkProcess($alternate->pid() === 20, 'A declared alternate argument vector is recognised.');
	refusedProcess(static fn() => (new SupervisedDaemon(new PrivateServiceState($directory), '/usr/local/sbin/svc', ['-f', 'x'], facts: $state,
		alternateArguments: [['-f', 'z']]))->pid(), 'An undeclared alternate vector');
	$state->processes = [];
	$state->process(20, 'svc', ['args' => ['svc: worker']] + $good);
	checkProcess($daemon($state, null, 'svc: worker')->pid() === 20, 'A retitled process is accepted only by its declared title.');
	refusedProcess(static fn() => $daemon($state, null, 'other title')->pid(), 'An undeclared title');
	// A daemon that rewrites its arguments is accepted when the locked supervisor owns it under the dropped user.
	$state->processes = [];
	$state->process(5, 'daemon', ['path' => '/usr/sbin/daemon', 'args' => ['daemon']])->process(20, 'svc', ['ppid' => 5, 'user' => 'drop', 'args' => ['svc']] + $good);
	refusedProcess(static fn() => $daemon($state, null, null, 'drop')->pid(), 'A rewritten vector without a supervisor record');
	$state->pidfiles[$pidfile . '.supervisor'] = ['pid' => 5, 'locked' => true, 'uid' => 0];
	checkProcess($daemon($state, null, null, 'drop')->pid() === 20, 'A child of the locked supervisor under the dropped user is accepted.');
	$state->processes[1]['user'] = 'root';
	refusedProcess(static fn() => $daemon($state, null, null, 'drop')->pid(), 'A child that kept another user');

	// 4. The restarting supervisor is recognised by the title that daemon(8) sets.
	$supervisorFile = $directory . '/supervisor.pid';
	file_put_contents($supervisorFile, "5\n");
	chmod($supervisorFile, 0600);
	$state = new FakeProcessFacts();
	$restart = new RestartingProcess(new PrivateServiceState($directory), 'observer', '/usr/local/sbin/svc', [], facts: $state);
	checkProcess(!$restart->supervising(), 'An absent or unlocked record is not a supervisor.');
	$state->pidfiles[$supervisorFile] = ['pid' => 5, 'locked' => true, 'uid' => 0];
	$state->process(5, 'daemon', ['args' => ['daemon: observer[6]']]);
	checkProcess($restart->supervising(), 'The supervisor title must be accepted.');
	$state->processes = [];
	$state->process(5, 'daemon', ['args' => ['daemon: observer2[6]']]);
	refusedProcess(static fn() => $restart->supervising(), 'A locked record under another title');
	unlink($supervisorFile);
	unlink($pidfile);
} finally {
	@unlink($directory . '/child.pid');
	@unlink($directory . '/supervisor.pid');
	@rmdir($directory);
}

// 5. Kea: the PID record must lead to the managed executable started with the active configuration.
$directory = rtrim(sys_get_temp_dir(), '/') . '/fs-kea-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
try {
	$file = $directory . '/process.pid';
	file_put_contents($file, "30\n");
	chmod($file, 0600);
	$state = new FakeProcessFacts();
	$kea = new KeaProcess($directory, '/usr/local/sbin/kea-dhcp4', $state, runDirectory: $directory);
	checkProcess($kea->pid() === null, 'An absent record means a stopped Kea.');
	$state->pidfiles[$file] = ['pid' => 30, 'locked' => true, 'uid' => 0];
	refusedProcess(static fn() => $kea->pid(), 'A locked record without a process');
	$state->process(30, 'kea-dhcp4', ['path' => '/usr/local/sbin/kea-dhcp4', 'args' => ['/usr/local/sbin/kea-dhcp4', '-c', $directory . '/active.json']]);
	checkProcess($kea->pid() === 30, 'The managed Kea is recognised.');
	$state->processes[0]['args'][2] = '/tmp/other.json';
	refusedProcess(static fn() => $kea->pid(), 'Another Kea configuration');
	$state->processes[0]['path'] = '/tmp/kea-dhcp4';
	refusedProcess(static fn() => $kea->pid(), 'Another Kea executable');
	$state->pidfiles[$file]['locked'] = false;
	checkProcess($kea->pid() === null, 'A stale record means a stopped Kea.');
} finally {
	@unlink($directory . '/process.pid');
	@rmdir($directory);
}

// 6. mDNS: a listener of the right owner, protocol and port decides the address family.
$sockets = new FakeSocketFacts();
$row = FakeSocketFacts::row(...);
$sockets->sockets = ['inet' => [$row('avahi', 'avahi-daemon', 40, 3, 'udp4', '', 5353), $row('root', 'other', 41, 3, 'udp4', '', 5353),
	$row('avahi', 'avahi-daemon', 40, 4, 'tcp4', '', 5353)],
	'inet6' => [$row('avahi', 'avahi-daemon', 40, 5, 'udp6', '', 5353), $row('avahi', 'avahi-daemon', 40, 6, 'udp6', '', 5354)]];
checkProcess(MdnsSockets::ready(40, 'both', [], 'avahi', $sockets) && MdnsSockets::ready(40, 'ipv4', [], null, $sockets) === false
	&& !MdnsSockets::ready(41, 'both', [], 'avahi', $sockets) && !MdnsSockets::ready(41, 'ipv6', [], null, $sockets)
		&& MdnsSockets::ready(41, 'ipv4', [], 'root', $sockets), 'The mDNS listener check misjudged ownership or family.');
unset($sockets->sockets['inet6']);
checkProcess(MdnsSockets::ready(40, 'ipv4', [], 'avahi', $sockets) && !MdnsSockets::ready(40, 'ipv6', [], 'avahi', $sockets),
	'A single-family listener satisfies only its family.');

echo "Process and socket facts: selection, locked pidfiles, supervised identity, Kea and mDNS checks verified.\n";
