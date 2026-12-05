<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* DHCP leases page leftovers: pool utilisation, high availability status and the lease description. */

use FreeSense\Dhcp\HaStatus;
use FreeSense\Dhcp\LeasePage;
use FreeSense\Dhcp\PoolUtilisation;
use FreeSense\Dhcp\StaticMapping;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function pool_check(bool $condition, string $message): void {
	if (!$condition) throw new RuntimeException($message);
}

// Pool utilisation: active leases per range, expired and other states do not count, infinite leases do.
$subnets = [['id' => 1, 'role' => 'lan', 'subnet' => '192.0.2.0/24', 'pools' => [['pool' => '192.0.2.100 - 192.0.2.109'], ['pool' => '192.0.2.50 - 192.0.2.59']]],
	['id' => 2, 'role' => 'opt1', 'subnet' => '198.51.100.0/24', 'pools' => [['pool' => '198.51.100.10 - 198.51.100.10']]]];
$lease = static fn(string $address, int $subnet, int $state = 0, int $time = 100, int $lifetime = 1000): array =>
	['ip-address' => $address, 'subnet-id' => $subnet, 'state' => $state, 'cltt' => $time, 'valid-lft' => $lifetime];
$rows = PoolUtilisation::rows($subnets, [
	$lease('192.0.2.100', 1), $lease('192.0.2.101', 1), $lease('192.0.2.102', 1, 1), $lease('192.0.2.103', 1, 0, 100, 50), $lease('192.0.2.104', 1, 0, 0, 4294967295),
	$lease('192.0.2.55', 1), $lease('192.0.2.150', 1), $lease('198.51.100.10', 2), $lease('192.0.2.100', 2), 'junk', ['state' => 0]], 500);
pool_check($rows === [
	['interface' => 'lan', 'from' => '192.0.2.50', 'to' => '192.0.2.59', 'used' => 1, 'capacity' => 10, 'percent' => 10],
	['interface' => 'lan', 'from' => '192.0.2.100', 'to' => '192.0.2.109', 'used' => 3, 'capacity' => 10, 'percent' => 30],
	['interface' => 'opt1', 'from' => '198.51.100.10', 'to' => '198.51.100.10', 'used' => 1, 'capacity' => 1, 'percent' => 100]], 'Pool rows: ' . json_encode($rows));
pool_check(PoolUtilisation::rows([['id' => 1, 'pools' => [['pool' => '192.0.2.9 - 192.0.2.1'], ['pool' => 'bad'], ['x' => 1]]]], [], 1) === [], 'Malformed ranges are skipped.');
pool_check(PoolUtilisation::rows([], [], 1) === [], 'No subnets, no rows.');

// High availability: the local node is always online; the remote one is offline out of touch, degraded after the heartbeat delay + 2 s.
$reply = static fn(array $remote): array => ['result' => 0, 'arguments' => ['high-availability' => [['ha-mode' => 'hot-standby', 'ha-servers' => [
	'local' => ['role' => 'primary', 'scopes' => ['fw1'], 'state' => 'hot-standby'],
	'remote' => $remote + ['role' => 'standby', 'last-scopes' => [], 'last-state' => 'hot-standby', 'age' => 3, 'in-touch' => true]]]]]];
$nodes = HaStatus::nodes($reply([]), 10000, ['local' => 'fw1', 'remote' => 'fw2']);
pool_check($nodes === [
	['type' => 'local', 'name' => 'fw1', 'role' => 'primary', 'state' => 'hot-standby', 'age' => null, 'status' => 'online'],
	['type' => 'remote', 'name' => 'fw2', 'role' => 'standby', 'state' => 'hot-standby', 'age' => 3, 'status' => 'online']], 'HA nodes: ' . json_encode($nodes));
pool_check(HaStatus::nodes($reply(['age' => 12]), 10000)[1]['status'] === 'degraded' && HaStatus::nodes($reply(['age' => 11]), 10000)[1]['status'] === 'online'
	&& HaStatus::nodes($reply(['in-touch' => false]), 10000)[1]['status'] === 'offline'
	&& HaStatus::nodes($reply(['communication-interrupted' => true]), 10000)[1]['status'] === 'offline', 'Remote node status rules.');
pool_check(HaStatus::nodes(['result' => 0, 'arguments' => ['pid' => 1]], 10000) === [] && HaStatus::nodes([], 10000) === [], 'No high availability section, no nodes.');

// Lease description: from the reservation of the lease; missing or unprintable text is null.
$record = ['ip-address' => '192.0.2.5', 'hw-address' => '02:00:00:00:00:01', 'subnet-id' => 1, 'valid-lft' => 30, 'cltt' => 100, 'state' => 0];
$page = static fn(array $reservation): array => LeasePage::read(['result' => 0, 'arguments' => ['leases' => [$record]]],
	[['id' => 1, 'subnet' => '192.0.2.0/24', 'reservations' => [$reservation]]], null, 10, 131)['leases'][0];
$reservation = ['ip-address' => '192.0.2.5', 'hw-address' => '02:00:00:00:00:01'];
pool_check($page($reservation + ['user-context' => ['description' => 'Office printer']])['description'] === 'Office printer'
	&& $page($reservation)['description'] === null && $page($reservation + ['user-context' => ['description' => "bad\x01"]])['description'] === null
	&& $page($reservation + ['user-context' => ['description' => 5]])['description'] === null, 'Lease description.');
pool_check(LeasePage::read(['result' => 0, 'arguments' => ['leases' => [$record]]], [['id' => 1, 'subnet' => '192.0.2.0/24']], null, 10, 131)['leases'][0]['description'] === null, 'A dynamic lease has no description.');
echo "DHCP pool utilisation, high availability status and lease description passed.\n";
