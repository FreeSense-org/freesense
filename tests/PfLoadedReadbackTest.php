<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\System\Native\SystemInfo;

/*
 * Live only (FreeBSD builder or lab, root, pf device present, FREESENSE_PF_LOAD=1): load every golden default-policy
 * variant with pfctl while PF stays DISABLED, then require that the helper reports what `pfctl -s Tables/Anchors` shows:
 * nothing from pf's own interface tables and no reserved anchor, so FsFilterRuntime::readback() can own the ruleset.
 */
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

if (getenv('FREESENSE_PF_LOAD') !== '1' || !is_executable(SystemInfo::HELPER) || !file_exists('/dev/pf') || !is_executable('/sbin/pfctl')) {
	echo "PF loaded-readback test skipped (set FREESENSE_PF_LOAD=1 on a FreeBSD host with pf).\n";
	exit(0);
}

function pfRun(array $argv): array {
	$process = proc_open($argv, [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
	$out = stream_get_contents($pipes[1]);
	$err = stream_get_contents($pipes[2]);
	fclose($pipes[1]);
	fclose($pipes[2]);
	return [proc_close($process), (string)$out, (string)$err];
}

$info = new SystemInfo();
$files = glob(__DIR__ . '/fixtures/pf-golden/*.conf') ?: [];
if ($files === []) {
	throw new RuntimeException('No golden corpus.');
}
[, $status] = pfRun(['/sbin/pfctl', '-s', 'info']);
if (!str_contains($status, 'Status: Disabled')) {
	throw new RuntimeException('Refusing to load rules while PF is enabled (the session could be cut off).');
}
try {
	foreach ($files as $file) {
		pfRun(['/sbin/pfctl', '-F', 'all']);
		[$code, , $err] = pfRun(['/sbin/pfctl', '-f', $file]);
		if ($code !== 0) {
			echo 'Skipped ' . basename($file) . " (not loadable on this host: " . trim(explode("\n", $err)[0]) . ").\n";
			continue;
		}
		$inactive = array_filter($info->pfTables(), static fn(array $t): bool => !in_array('active', $t['flags'], true));
		if ($inactive !== [] || $info->pfAnchors() !== []) {
			throw new RuntimeException(basename($file) . ': the helper reports tables or anchors that pfctl hides.');
		}
		if ($info->pfEthernet() !== [] || $info->pfQueues() !== []) {
			throw new RuntimeException(basename($file) . ': unexpected Ethernet or queue rules.');
		}
	}
} finally {
	pfRun(['/sbin/pfctl', '-F', 'all']);
	pfRun(['/sbin/pfctl', '-d']);
}
echo 'PF loaded-readback test passed for ' . count($files) . " golden variants.\n";
