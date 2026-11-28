<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\System\Native\SystemInfo;

/* Live check against the real helper: the holders query reports this process with its open mode and user.
 * Skipped where the helper is not installed (anywhere but FreeBSD). */
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

if (!is_executable(SystemInfo::HELPER)) {
	echo 'Holders test skipped: ' . SystemInfo::HELPER . " is not installed here.\n";
	exit(0);
}

function holdersCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

/** @return array<string,mixed>|null the row of this process, if the helper reported it */
function mine(SystemInfo $info, string $path): ?array {
	foreach ($info->holders($path) as $row) {
		if (($row['pid'] ?? null) === getmypid()) return $row;
	}
	return null;
}

$info = new SystemInfo();
$path = '/tmp/freesense-holders-' . bin2hex(random_bytes(6));
try {
	holdersCheck(file_put_contents($path, "x\n") === 2, 'Cannot create the fixture file.');
	holdersCheck(mine($info, $path) === null, 'An unopened file reported this process.');

	$write = fopen($path, 'w');
	$row = mine($info, $path);
	holdersCheck($row !== null && str_contains($row['flags'], 'w') && !str_contains($row['flags'], 'r'), 'A write descriptor was not reported as w.');
	holdersCheck(is_int($row['fd']) && is_string($row['comm']) && is_string($row['user']) && $row['user'] === get_current_user_name(), 'The holder row lacks its user.');
	fclose($write);
	holdersCheck(mine($info, $path) === null, 'A closed file still reported this process.');

	$read = fopen($path, 'r');
	$row = mine($info, $path);
	holdersCheck($row !== null && $row['flags'] === 'r', 'A read descriptor was not reported as r.');
	fclose($read);

	$both = fopen($path, 'r+');
	$row = mine($info, $path);
	holdersCheck($row !== null && $row['flags'] === 'rw', 'A read-write descriptor was not reported as rw.');
	fclose($both);

	$append = fopen($path, 'a');
	$row = mine($info, $path);
	holdersCheck($row !== null && str_contains($row['flags'], 'w') && str_contains($row['flags'], 'a'), 'An append descriptor was not reported as wa.');
	fclose($append);
} finally {
	@unlink($path);
}
echo "Holders checks passed.\n";

function get_current_user_name(): string {
	$entry = posix_getpwuid(posix_geteuid());
	return is_array($entry) ? $entry['name'] : (string)posix_geteuid();
}
