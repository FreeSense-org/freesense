<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Http\Interfaces\NicStatusRoutes;
use FreeSense\Network\Nic\NicStatusFactory;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Web\InterfaceWidget;

require dirname(__DIR__, 2) . '/src/usr/local/FreeSense/autoload.php';

if (PHP_OS !== 'FreeBSD' || PHP_MAJOR_VERSION !== 8 || PHP_MINOR_VERSION !== 6) {
	throw new RuntimeException('Requires FreeBSD PHP 8.6.');
}
$xml = '<freesense format="2.0"><interfaces><lan><enable/><if>lo0</if><descr>Loopback</descr></lan></interfaces></freesense>';
$doc = new DOMDocument();
$doc->loadXML($xml);
$service = NicStatusFactory::fromDocument($doc);
$routes = new NicStatusRoutes($service, static fn(string $page, string $scope): bool => $page === 'status_interfaces.php' && $scope === 'status:read');
[$code, $body] = $routes->handle('GET', '/api/v1/status/nics');
if ($code !== 200 || array_column($body['data'], 'device') !== ['lo0'] || $body['data'][0]['kind'] !== 'loopback'
	|| !is_int($body['data'][0]['counters']['in_bytes']) || !is_int($body['data'][0]['counters']['out_drops'])
	|| !in_array('127.0.0.1', array_column($body['data'][0]['ipv4'], 'address'), true)) {
	throw new RuntimeException('Live assigned loopback list failed.');
}
[$code, $body] = $routes->handle('GET', '/api/v1/status/nics/lan');
if ($code !== 200 || $body['data']['mtu'] < 1 || !str_contains((new InterfaceWidget($routes))->detail('lan'), '127.0.0.1')) {
	throw new RuntimeException('Live loopback detail or widget failed.');
}
if ((new SnapshotCollector())->collect('missing9876')->devices !== []) {
	throw new RuntimeException('Missing-device snapshot was not empty.');
}
echo "FreeBSD " . php_uname('r') . ' ' . php_uname('m') . ' PHP ' . PHP_VERSION . " native NIC checks OK\n";
