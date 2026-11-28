<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Console\BootProgress;
use FreeSense\System\CommandOutput;

require dirname(__DIR__) . '/autoload.php';

// init owns these devices until rc exits. The callout device works without a modem carrier.
$screens = [];
foreach (['/dev/ttyv0', '/dev/cuau0'] as $device) {
	if (!file_exists($device) || filetype($device) !== 'char' || !($out = @fopen($device, 'r+e'))) {
		continue;
	}
	if ($device === '/dev/cuau0') {
		CommandOutput::read(['/bin/stty', '-f', $device, '115200', 'clocal']);
	}
	$size = CommandOutput::read(['/bin/stty', '-f', $device, 'size'])->stdout;
	[$rows, $columns] = array_pad(explode(' ', trim($size)), 2, '');
	$screens[] = [$out, (int)$columns ?: 80, (int)$rows ?: 24];
}

$progress = new BootProgress();
$draw = static function () use ($screens, $progress): void {
	foreach ($screens as [$out, $columns, $rows]) {
		fwrite($out, $progress->frame($columns, $rows));
		fflush($out);
	}
};
$details = !$screens;
$unmute = static function (): void {
	CommandOutput::read(['/sbin/sysctl', 'kern.consmute=0']);
};
if ($details) {
	$unmute();
} else {
	$draw();
}
$rc = proc_open(['/bin/sh', '/etc/rc', ...array_slice($argv, 1)], [
	0 => STDIN, 1 => ['pipe', 'w'], 2 => ['redirect', 1],
], $pipes);
if ($rc === false) {
	$unmute();
	fwrite(STDERR, "FreeSense could not start /etc/rc.\n");
	exit(1);
}
stream_set_blocking($pipes[1], false);
$partial = '';
do {
	$chunk = '';
	$read = [$pipes[1]];
	$write = $except = null;
	if (stream_select($read, $write, $except, 0, 200000) > 0) {
		$chunk = fread($pipes[1], 32768);
		if (is_string($chunk) && $chunk !== '') {
			// Recovery questions can arrive without a newline. Hand control back to the system console.
			if (!$details && preg_match('/ENTER FULL PATHNAME|MANUAL (?:fsck|INTERVENTION)|FIX\\? |CONTINUE\\? |\\[y\\/n\\]/i', $partial . $chunk)) {
				$unmute();
				$details = true;
				fwrite(STDOUT, "\nFreeSense startup requires operator attention.\n" . $partial);
			}
			if ($details) {
				fwrite(STDOUT, $chunk);
			}
			$lines = explode("\n", $partial . $chunk);
			$partial = substr(array_pop($lines), -4096);
			foreach ($lines as $line) {
				if ($progress->observe($line) && !$details) {
					$draw();
				}
			}
		}
	}
	$status = proc_get_status($rc);
	// Some daemons inherit rc output. Drain available bytes without waiting on their lifetime.
} while ($status['running'] || ($chunk !== false && $chunk !== ''));
fclose($pipes[1]);
$closed = proc_close($rc);
$code = $status['exitcode'] >= 0 ? $status['exitcode'] : ($closed >= 0 ? $closed : 1);
if ($partial !== '') {
	$progress->observe($partial);
}
$progress->finish($code);
if (!$details) {
	$draw();
}
// Only allowlisted stage labels enter the local console history.
umask(0077);
$file = tempnam('/var/run', 'freesense-boot-');
if (is_string($file) && dirname($file) === '/var/run') {
	if (file_put_contents($file, $progress->summary()) !== false) {
		rename($file, '/var/run/freesense-boot-summary');
	} else {
		unlink($file);
	}
}
exit($code);
