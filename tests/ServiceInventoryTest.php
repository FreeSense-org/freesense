<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\System\CommandOutput;
use FreeSense\System\ServiceInventory;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\ManagementRouter;
use FreeSense\Http\FormError;
use FreeSense\Http\System\ServiceControlForm;

require __DIR__ . '/../src/usr/local/FreeSense/autoload.php';

$called = [];
$inventory = new ServiceInventory(static function (array $argv, int $limit) use (&$called): CommandOutput {
	if (array_slice($argv, 0, 4) !== ['/usr/bin/timeout', '-s', 'KILL', '2'] || $argv[5] !== 'status' || $limit !== 4096) {
		throw new LogicException('The service inventory issued an unexpected command.');
	}
	$called[] = $argv[4];
	return match ($argv[4]) {
		'/usr/local/sbin/freesense-dhcp4' => new CommandOutput(0, "DHCPv4 running with verified LAN binding.\n"),
		'/usr/local/sbin/freesense-kea6' => new CommandOutput(1, "DHCPv6 server stopped.\n"),
		'/usr/local/sbin/freesense-dhcp-relay' => new CommandOutput(0, "DHCP relay running.\nDHCPv6 relay stopped.\n"),
		'/usr/local/sbin/freesense-resolver' => new CommandOutput(0, "Resolver stopped.\n"),
		'/usr/local/sbin/freesense-dns-forwarder' => new CommandOutput(0, "DNS Forwarder stopped.
"),
		'/usr/local/sbin/freesense-upnp' => new CommandOutput(0, "UPnP running.
"),
		'/usr/local/sbin/freesense-igmpproxy' => new CommandOutput(1, "IGMP proxy stopped.
"),
		'/usr/local/sbin/freesense-snmp' => new CommandOutput(0, "SNMP running.
"),
		'/usr/local/sbin/freesense-portal' => new CommandOutput(1, 'Captive portal stopped.'),
		'/usr/local/sbin/freesense-filterlog' => new CommandOutput(1, '{"state":"stopped","path":"/private-fixture"}'),
		default => throw new LogicException('The probe is not in the inventory.'),
	};
});
$rows = $inventory->snapshot();
if (array_column($rows, 'state', 'id') !== ['dhcp4' => 'running', 'kea6' => 'stopped', 'dhcrelay' => 'running', 'resolver' => 'stopped', 'dns-forwarder' => 'stopped',
	'upnp' => 'running', 'igmpproxy' => 'stopped', 'snmp' => 'running', 'captiveportal' => 'stopped', 'filterlog' => 'stopped']
	|| count(array_unique($called)) !== 10 || str_contains(json_encode($rows), 'private-fixture')) {
	throw new RuntimeException('Service observations were not normalized.');
}

$failure = new ServiceInventory(static fn (array $argv): CommandOutput => match ($argv[4]) {
	'/usr/local/sbin/freesense-dhcp4' => new CommandOutput(124, 'DHCPv4 stopped.'),
	'/usr/local/sbin/freesense-kea6' => new CommandOutput(0, 'unexpected'),
	'/usr/local/sbin/freesense-dhcp-relay' => new CommandOutput(1, 'malformed'),
	'/usr/local/sbin/freesense-resolver' => throw new RuntimeException('private native failure'),
	'/usr/local/sbin/freesense-dns-forwarder' => new CommandOutput(0, 'malformed'),
	'/usr/local/sbin/freesense-upnp', '/usr/local/sbin/freesense-igmpproxy', '/usr/local/sbin/freesense-snmp' => new CommandOutput(0, 'malformed'),
	'/usr/local/sbin/freesense-portal' => new CommandOutput(0, 'malformed'),
	'/usr/local/sbin/freesense-filterlog' => new CommandOutput(0, 'malformed'),
});
if (array_column($failure->snapshot(), 'state') !== array_fill(0, 10, 'unavailable')) {
	throw new RuntimeException('An unverified service was reported as stopped or running.');
}

$directory = sys_get_temp_dir() . '/fs-service-inventory-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
try {
	$store = new ConfigurationStore($directory);
	$secret = str_repeat('N', 43);
	$configuration = static fn (string $grant, string $scope): string => '<freesense format="2.0"><system><user><name>tester</name>'
		. '<priv>page-system-restapi-keys</priv><priv>' . $grant . '</priv></user></system><restapi><enable/>'
		. '<apitoken><username>tester</username><id>000000000001</id><scopes>' . $scope . '</scopes><hash>'
		. hash('sha256', $secret) . '</hash></apitoken></restapi></freesense>';
	$router = new ManagementRouter(dirname(__DIR__) . '/src/usr/local', $directory, '', '', 0);
	$request = ['HTTP_HOST' => '127.0.0.1:8080', 'SERVER_PORT' => 8080, 'REMOTE_ADDR' => '127.0.0.1',
		'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/api/v1/status/services',
		'HTTP_AUTHORIZATION' => 'Bearer fsk_000000000001_' . $secret];
	$store->save($configuration('page-status-services', 'status.services:read'));
	$allowed = $router->dispatch($request)->packet();
	if ($allowed['status'] !== 200 || count($allowed['body']['data']) !== 10) {
		throw new RuntimeException('The authorized read did not return the service inventory.');
	}
	$store->save($configuration('page-status-gateways', 'status.services:read'));
	if ($router->dispatch($request)->packet()['status'] !== 403) {
		throw new RuntimeException('A different page grant authorized the service inventory.');
	}
	$store->save($configuration('page-status-services', 'interfaces:read'));
	if ($router->dispatch($request)->packet()['status'] !== 403) {
		throw new RuntimeException('A different API scope authorized the service inventory.');
	}
	$actions = [];
	$control = new ServiceControlForm(static function (DOMDocument $doc, string $action) use (&$actions): bool {
		$actions[] = $action;
		return $action !== 'stop';
	});
	$deny = static fn (DOMDocument $doc) => throw new FormError(403, 'forbidden', 'Denied fixture command.');
	try {
		$control->execute($store, ['service' => 'filterlog', 'action' => 'stop'], $deny);
		throw new RuntimeException('The action ran without a fresh grant.');
	} catch (FormError $denied) {
		if ($denied->status !== 403 || $actions !== []) {
			throw new RuntimeException('Unauthorized service action reached the owner.');
		}
	}
	foreach (['start' => 'running', 'stop' => 'stopped', 'restart' => 'running'] as $action => $state) {
		$response = $control->execute($store, ['service' => 'filterlog', 'action' => $action], static fn (DOMDocument $doc) => null);
		if ($response !== ['service' => 'filterlog', 'state' => $state]) {
			throw new RuntimeException('The action did not report its verified state.');
		}
	}
	try {
		$control->execute($store, ['service' => 'ssh', 'action' => 'start'], static fn (DOMDocument $doc) => null);
		throw new RuntimeException('An unapproved service owner was invoked.');
	} catch (FormError $unknown) {
		if ($unknown->status !== 422 || $actions !== ['start', 'stop', 'restart']) {
			throw new RuntimeException('The allowlist did not isolate the service owner.');
		}
	}
} finally {
	$contents = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($directory, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
	foreach ($contents as $file) {
		$file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
	}
	rmdir($directory);
}
echo "Service inventory normalized status, contained query failures and enforced the independent read grant.\n";
