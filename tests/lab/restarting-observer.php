<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\System\{CommandOutput,LocalAdministrator,PrivateServiceState,RestartingObserver};

require ($argv[1] ?? dirname(__DIR__,2) . '/src/usr/local') . '/FreeSense/autoload.php';
LocalAdministrator::requireFreeBsd();
$dir = realpath(sys_get_temp_dir()) . '/fs-observer-' . bin2hex(random_bytes(8));
$state = new PrivateServiceState($dir);
$program = $dir . '/observer.php';
$source = <<<'PHP'
<?php
declare(strict_types=1);
if ($argv !== [__FILE__, 'watch']) exit(64);
file_put_contents(__DIR__ . '/entered', (string)getmypid());
sleep(20);
PHP;
file_put_contents($program,$source);
$observer = new RestartingObserver($state,'freesense-lab-observer-'.basename($dir),$program);
try {
	$observer->start();
	$first = $observer->pid();
	for ($i=0; $i<20 && !file_exists($dir.'/entered'); ++$i) usleep(25000);
	if ($first === null || file_get_contents($dir . '/entered') !== (string)$first) throw new RuntimeException('The PHP watch entry did not receive the original arguments.');
	if (CommandOutput::read(['/bin/kill','-KILL',(string)$first],64)->exitCode !== 0) throw new RuntimeException('Could not interrupt the private observer.');
	$recovered = false;
	for ($i=0; $i<80; ++$i) {
		usleep(50000);
		try { $next = $observer->pid(); } catch (RuntimeException) { continue; }
		if ($next !== null && $next !== $first && file_get_contents($dir . '/entered') === (string)$next) { $recovered=true; break; }
	}
	if (!$recovered) throw new RuntimeException('The PHP readiness observer did not resume.');
	$observer->stop();
	if ($observer->pid() !== null) throw new RuntimeException('The PHP readiness observer survived its owned stop.');
	echo "The original PHP watch entrypoint restarted after a child exit and its supervisor stopped cleanly.\n";
} finally {
	$observer->stop();
	foreach (['observer.php','entered','child.pid','supervisor.pid'] as $file) if (is_file($dir . '/' . $file)) unlink($dir . '/' . $file);
	rmdir($dir);
}
