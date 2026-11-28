<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

/*
 * Native (B5 of planning/base-os-full-plan.md): every absolute executable path that System code calls from
 * usr/local/{FreeSense/lib,sbin,libexec,etc} must exist on the appliance, or be listed by System\ProgramAvailability
 * (a program from a package that may be missing, whose page says "Saved; needs a package that is not installed").
 * Every `service <name>` call needs an rc.d script on the appliance, or its program must be on that list.
 *
 * Run on the appliance: php tests/appliance/ShippedProgramsTest.php
 * Run against an installed image mounted elsewhere: FREESENSE_APPLIANCE_ROOT=/mnt/image php ... (paths are read below it).
 * Add --list to print every path and its state.
 */

use FreeSense\System\ProgramAvailability;

require dirname(__DIR__, 2) . '/src/usr/local/FreeSense/autoload.php';

if (PHP_OS !== 'FreeBSD' || PHP_MAJOR_VERSION !== 8 || PHP_MINOR_VERSION !== 6) {
	throw new RuntimeException('Requires FreeBSD PHP 8.6.');
}
$source = dirname(__DIR__, 2) . '/src/usr/local';
$root = rtrim((string)getenv('FREESENSE_APPLIANCE_ROOT'), '/');
$list = in_array('--list', $argv, true);

/** Every file under the scanned trees of the System source. */
$files = [];
foreach (['FreeSense/lib', 'sbin', 'libexec', 'etc'] as $tree) {
	$walker = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($source . '/' . $tree, FilesystemIterator::SKIP_DOTS));
	foreach ($walker as $file) if ($file->isFile()) $files[] = $file->getPathname();
}
sort($files);
if (count($files) < 100) throw new RuntimeException('The System source tree looks incomplete: ' . count($files) . ' files.');

$programs = [];
$services = [];
foreach ($files as $file) {
	$text = (string)file_get_contents($file);
	$where = substr($file, strlen($source) + 1);
	// A directory prefix (`libexec/ipsec/charon`) or a glob (`freesense-ppp-*`) is not a program path of its own.
	preg_match_all('#(?<![\w./-])((?:/usr/local|/usr)?/(?:s?bin|libexec)/[A-Za-z0-9_.+-]++)(?![/*])#', $text, $m);
	foreach (array_unique($m[1]) as $path) {
		if (str_ends_with($path, '.')) $path = rtrim($path, '.');
		$programs[$path][] = $where;
	}
	preg_match_all("#/usr/sbin/service'\\s*,\\s*'([a-z0-9_-]+)'#", $text, $m);
	foreach (array_unique($m[1]) as $name) $services[$name][] = $where;
}
ksort($programs);
ksort($services);
if (!isset($programs['/sbin/pfctl'], $programs['/usr/sbin/service'], $programs['/usr/local/sbin/kea-dhcp4'])) {
	throw new RuntimeException('The path scan missed known callers.');
}

$allowed = ProgramAvailability::allowList();
// rc.d scripts that come with a package on the allow-list.
$serviceFeature = ['sshguard' => 'sshguard'];
if (!is_file($root . '/usr/local/FreeSense/autoload.php')) {
	throw new RuntimeException('Run this on the appliance, or set FREESENSE_APPLIANCE_ROOT to a mounted installed image.');
}
$present = static fn(string $path): bool => is_file($root . $path) && is_executable($root . $path);

$missing = [];
$allowedMissing = [];
$staleAllowance = [];
foreach ($programs as $path => $callers) {
	$state = $present($path) ? 'present' : (isset($allowed[$path]) ? 'allowed' : 'MISSING');
	if ($state === 'MISSING') $missing[$path] = $callers;
	if ($state === 'allowed') $allowedMissing[$path] = $allowed[$path];
	if ($list) printf("%-8s %-48s %s\n", $state, $path, implode(', ', array_slice(array_unique($callers), 0, 3)));
}
foreach ($services as $name => $callers) {
	$script = null;
	foreach (['/etc/rc.d/', '/usr/local/etc/rc.d/'] as $dir) if (is_file($root . $dir . $name)) $script = $dir . $name;
	$feature = $serviceFeature[$name] ?? null;
	$state = $script !== null ? 'present' : ($feature !== null && !(new ProgramAvailability(null, $root))->installed($feature) ? 'allowed' : 'MISSING');
	if ($state === 'MISSING') $missing['service ' . $name] = $callers;
	if ($list) printf("%-8s %-48s %s\n", $state, 'service ' . $name, implode(', ', array_slice(array_unique($callers), 0, 3)));
}
// An allowance for a program that is installed after all is harmless, but say so: the entry can leave ProgramAvailability
// once its port is in the System RUN_DEPENDS.
foreach ($allowed as $path => $reason) {
	if ($present($path) || is_file($root . $path)) $staleAllowance[] = $path;
}

if ($missing !== []) {
	$lines = [];
	foreach ($missing as $path => $callers) $lines[] = $path . ' (called from ' . implode(', ', array_slice(array_unique($callers), 0, 3)) . ')';
	fwrite(STDERR, "Programs System code calls that the appliance does not have:\n  " . implode("\n  ", $lines) . "\n");
	throw new RuntimeException(count($missing) . ' program(s) missing on the appliance.');
}
echo 'FreeBSD ' . php_uname('r') . ' PHP ' . PHP_VERSION . ': ' . count($programs) . ' program paths and ' . count($services)
	. ' services checked; ' . count($allowedMissing) . " allowed missing (package not installed, page shows the notice)"
	. ($staleAllowance === [] ? '' : '; installed despite an allowance: ' . implode(' ', $staleAllowance)) . "\nShippedProgramsTest OK\n";
