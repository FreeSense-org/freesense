<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Network\Interfaces\WanLease;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

$lease = <<<'LEASE'
lease {
  interface "em0";
  fixed-address 198.51.100.2;
  option subnet-mask 255.255.255.0;
  option routers 198.51.100.1;
  expire 4 2026/01/01 01:00:00;
}
LEASE;
$now = strtotime('2026-01-01T00:30:00Z');
$matches = static fn(string $text, int $time): bool => WanLease::observation($text, 'em0', '198.51.100.2', 24, '198.51.100.1', $time) !== null;
if (!$matches($lease, $now) || $matches($lease, $now + 1800)) {
	throw new RuntimeException('The current lease must expire at its exact UTC boundary.');
}
// FreeBSD's dhclient writes the month and the day without a leading zero; the time keeps two digits.
foreach (['2026/1/1', '2026/1/01', '2026/01/1'] as $date) {
	if (!$matches(str_replace('2026/01/01', $date, $lease), $now) || $matches(str_replace('2026/01/01', $date, $lease), $now + 1800)) {
		throw new RuntimeException("A lease dated $date was not read with its exact expiry.");
	}
}
foreach ([['"em0"', '"em1"'], ['198.51.100.2;', '198.51.100.5;'], ['255.255.255.0', '255.255.255.128'],
	['198.51.100.1;', '198.51.100.3;'], ['198.51.100.1;', '198.51.100.1,198.51.100.3;'], ['2026/01/01', '2026/02/31'],
	['2026/01/01', '2026/2/31'], ['2026/01/01', '2026/13/1'], ['2026/01/01', '2026/1/0'], ['2026/01/01', '2026/001/1'],
	['01:00:00;', '24:00:00;'],
	['01:00:00;', '01:00:00;' . "\n  expire 4 2031/01/01 01:00:00;"]] as [$from, $to]) {
	if ($matches($lease . "\n" . str_replace($from, $to, $lease), $now)) {
		throw new RuntimeException('An invalid last lease was accepted using a previous lease.');
	}
}
if ($matches($lease . "\nlease {\n", $now) || $matches(str_repeat(' ', 1048577) . $lease, $now)) {
	throw new RuntimeException('A partial or unbounded lease database was accepted.');
}
$receipt = WanLease::observation($lease, 'em0', '198.51.100.2', 24, '198.51.100.1', $now);
if ($receipt === null || $receipt->expiresAt !== $now + 1800 || $receipt->address !== '198.51.100.2' || $receipt->prefix !== 24
	|| $receipt->device !== 'em0' || $receipt->gateway !== '198.51.100.1') {
	throw new RuntimeException('The verified lease tuple and expiry must come from the same record.');
}
foreach ([['198.51.100.0', 24, false], ['198.51.100.255', 24, false], ['198.51.100.3', 31, true],
	['198.51.100.3', 32, false], ['198.51.100.2', 31, false]] as [$router, $prefix, $valid]) {
	$text = str_replace(['option routers 198.51.100.1;', '255.255.255.0;'],
		["option routers $router;", long2ip(-1 << (32 - $prefix)) . ';'], $lease);
	if ((WanLease::observation($text, 'em0', '198.51.100.2', $prefix, $router, $now) !== null) !== $valid) {
		throw new RuntimeException('Incorrect DHCP next hop for the observed subnet.');
	}
}
if (WanLease::observation(str_replace('198.51.100.', '169.254.6.', $lease), 'em0', '169.254.6.2', 24, '169.254.6.1', $now) !== null) {
	throw new RuntimeException('A link-local router cannot confirm this WAN uplink.');
}
if (fileowner(__FILE__) === 0 || (function_exists('posix_geteuid') && posix_geteuid() === 0)) {
	$dir = sys_get_temp_dir() . '/fs-lease-' . bin2hex(random_bytes(8));
	mkdir($dir, 0700);
	$path = "$dir/dhclient.leases.em0";
	$deadline = time() + 600;
	$data = str_replace('4 2026/01/01 01:00:00', gmdate('w Y/m/d H:i:s', $deadline), $lease);
	try {
		file_put_contents($path, $data);
		if (fileowner($path) === 0) {
			$read = fn() => WanLease::confirm('em0', '198.51.100.2', 24, '198.51.100.1', $dir);
			if ($read()->expiresAt !== $deadline) {
				throw new RuntimeException('The verified file does not match its expiry.');
			}
			$refuse = static function () use ($read): void {
				try {
					$read();
				} catch (RuntimeException) {
					return;
				}
				throw new RuntimeException('An untrusted lease file was accepted.');
			};
			// The routing observer reads the same file for the learned gateway.
			file_put_contents($path, str_replace('4 2026/01/01 01:00:00', '4 2099/1/2 03:04:05', $lease) . "\n");
			if (WanLease::current('em0', $dir) !== ['address' => '198.51.100.2', 'prefix' => 24, 'gateway' => '198.51.100.1']) {
				throw new RuntimeException('The current lease with an unpadded date was not read.');
			}
			foreach ([['"em0"', '"em1"'], ['255.255.255.0', '255.0.255.0'], ['option routers 198.51.100.1', 'option routers 203.0.113.1']] as [$from, $to]) {
				file_put_contents($path, str_replace($from, $to, $data));
				if (WanLease::current('em0', $dir) !== null) throw new RuntimeException('Invalid lease supplied a routing gateway.');
			}
			file_put_contents($path, $data);
			chmod($path, 0666);
			$refuse();
			chmod($path, 0600);
			link($path, "$dir/other");
			$refuse();
			unlink($path);
			symlink("$dir/other", $path);
			$refuse();
		}
	} finally {
		if (file_exists($path) || is_link($path)) unlink($path);
		if (file_exists("$dir/other")) unlink("$dir/other");
		rmdir($dir);
	}
}
echo "Stock DHCP lease device, address, single gateway, subnet, latest record and expiry passed.\n";
