<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\System\CommandOutput;
use FreeSense\System\ServiceInventory;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\ManagementRouter;
use FreeSense\Http\FormError;
use FreeSense\Http\System\ServiceControlForm;
use FreeSense\System\ServiceController;

require __DIR__ . '/../src/usr/local/FreeSense/autoload.php';

$called = [];
$ok = static fn(string $text, int $code = 0): CommandOutput => new CommandOutput($code, $text);
$inventory = new ServiceInventory(static function (array $argv, int $limit) use (&$called, $ok): CommandOutput {
	if (array_slice($argv, 0, 4) !== ['/usr/bin/timeout', '-s', 'KILL', '2'] || $limit !== 65536) {
		throw new LogicException('The service inventory issued an unexpected command.');
	}
	$command = implode(' ', array_slice($argv, 4));
	$called[] = $command;
	return match ($command) {
		'/usr/local/sbin/freesense-dhcp4 status' => $ok("DHCPv4 running with verified LAN binding.\n"),
		'/usr/local/sbin/freesense-kea6 status' => $ok("DHCPv6 server stopped.\n", 1),
		'/usr/local/sbin/freesense-dhcp-relay status' => $ok("DHCP relay running.\nDHCPv6 relay stopped.\n"),
		'/usr/local/sbin/freesense-resolver status' => $ok("Resolver stopped.\n"),
		'/usr/local/sbin/freesense-dns-forwarder status' => $ok("DNS Forwarder stopped.\n"),
		'/usr/sbin/service ntpd onestatus' => $ok("ntpd is running as pid 321.\n"),
		'/usr/local/sbin/freesense-ra status' => $ok('{"running":false}' . "\n", 1),
		'/usr/sbin/service syslogd onestatus' => $ok("syslogd is running as pid 99.\n"),
		'/usr/sbin/service sshd onestatus' => $ok("sshd is not running.\n", 1),
		'/usr/local/sbin/freesense-gateway-monitor running' => $ok("Gateway monitor running.\n"),
		'/usr/local/sbin/freesense-ipsec status' => $ok("IPsec stopped.\n", 1),
		'/usr/local/sbin/freesense-openvpn status' => $ok(json_encode(['servers' => [['running' => true], ['running' => false]], 'peers' => [], 'clients' => [['link' => ['state' => 'CONNECTED']]]])),
		'/usr/local/sbin/freesense-ppp status' => $ok(json_encode(['links' => [['running' => true], ['running' => true]], 'servers' => []])),
		'/usr/local/sbin/freesense-upnp status' => $ok("UPnP running.\n"),
		'/usr/local/sbin/freesense-igmpproxy status' => $ok("IGMP proxy stopped.\n", 1),
		'/usr/local/sbin/freesense-snmp status' => $ok("SNMP running.\n"),
		'/usr/local/sbin/freesense-portal status' => $ok('Captive portal stopped.', 1),
		'/usr/local/sbin/freesense-filterlog status' => $ok('{"state":"stopped","path":"/private-fixture"}', 1),
		default => throw new LogicException('The probe is not in the inventory.'),
	};
});
$rows = $inventory->snapshot();
$expected = ['dhcp4' => 'running', 'kea6' => 'stopped', 'dhcrelay' => 'running', 'resolver' => 'stopped', 'dns-forwarder' => 'stopped',
	'ntpd' => 'running', 'radvd' => 'stopped', 'syslogd' => 'running', 'sshd' => 'stopped', 'dpinger' => 'running', 'ipsec' => 'stopped',
	'openvpn' => 'degraded', 'ppp' => 'running', 'upnp' => 'running', 'igmpproxy' => 'stopped', 'snmp' => 'running', 'captiveportal' => 'stopped',
	'filterlog' => 'stopped'];
if (array_column($rows, 'state', 'id') !== $expected || count(array_unique($called)) !== count($expected) || str_contains(json_encode($rows), 'private-fixture')) {
	throw new RuntimeException('Service observations were not normalized: ' . json_encode(array_column($rows, 'state', 'id')));
}
if (array_column($rows, 'actions', 'id')['ppp'] !== ['start', 'restart'] || array_column($rows, 'actions', 'id')['sshd'] !== ['start', 'stop', 'restart']) {
	throw new RuntimeException('A service offers an action its owner cannot perform.');
}

$failure = new ServiceInventory(static fn (array $argv): CommandOutput => match (implode(' ', array_slice($argv, 4))) {
	'/usr/local/sbin/freesense-dhcp4 status' => new CommandOutput(124, 'DHCPv4 stopped.'),
	'/usr/local/sbin/freesense-resolver status' => throw new RuntimeException('private native failure'),
	'/usr/sbin/service ntpd onestatus', '/usr/sbin/service syslogd onestatus', '/usr/sbin/service sshd onestatus' => new CommandOutput(127, ''),
	'/usr/local/sbin/freesense-openvpn status', '/usr/local/sbin/freesense-ppp status' => new CommandOutput(0, 'not json'),
	'/usr/local/sbin/freesense-ra status' => new CommandOutput(0, '{"running":false}'),
	default => new CommandOutput(0, 'malformed'),
});
if (array_column($failure->snapshot(), 'state') !== array_fill(0, count($expected), 'unavailable')) {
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
	if ($allowed['status'] !== 200 || count($allowed['body']['data']) !== 18) {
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
	$commands = [];
	$controller = new ServiceController(static function (array $argv) use (&$commands): CommandOutput {
		$commands[] = implode(' ', $argv);
		// The status probe: the filter log collector is up after the start, down after the stop.
		if (($argv[4] ?? '') === '/usr/local/sbin/freesense-filterlog' && ($argv[5] ?? '') === 'status') {
			return end($commands) === null ? new CommandOutput(1, '') : new CommandOutput(str_contains(implode("\n", $commands), 'filterlog stop') ? 1 : 0,
				str_contains(implode("\n", $commands), 'filterlog stop') ? '{"state":"stopped"}' : '{"state":"running"}');
		}
		return new CommandOutput(0, '');
	});
	$control = new ServiceControlForm($controller);
	foreach ([[], ['confirm' => false]] as $unconfirmed) {
		try {
			$control->execute($store, ['service' => 'filterlog', 'action' => 'stop'] + $unconfirmed, static fn(DOMDocument $doc) => null);
			throw new RuntimeException('An unconfirmed service action ran.');
		} catch (FormError $error) {
			if ($error->status !== 422 || $commands !== []) throw new RuntimeException('Unconfirmed service action reached the owner.');
		}
	}
	$deny = static fn (DOMDocument $doc) => throw new FormError(403, 'forbidden', 'Denied fixture command.');
	try {
		$control->execute($store, ['service' => 'filterlog', 'action' => 'stop', 'confirm' => true], $deny);
		throw new RuntimeException('The action ran without a fresh grant.');
	} catch (FormError $denied) {
		if ($denied->status !== 403 || $commands !== []) {
			throw new RuntimeException('Unauthorized service action reached the owner.');
		}
	}
	$response = $control->execute($store, ['service' => 'filterlog', 'action' => 'start', 'confirm' => true], static fn (DOMDocument $doc) => null);
	if ($response !== ['service' => 'filterlog', 'state' => 'running'] || $commands[0] !== '/usr/bin/timeout -f -k 5 90 /usr/local/sbin/freesense-filterlog start') {
		throw new RuntimeException('The start did not run the owner command and report its verified state: ' . json_encode($commands));
	}
	foreach ([['service' => 'ssh', 'action' => 'start'], ['service' => 'ppp', 'action' => 'stop'], ['service' => 'sshd', 'action' => 'reload']] as $bad) {
		$before = count($commands);
		try {
			$control->execute($store, $bad + ['confirm' => true], static fn (DOMDocument $doc) => null);
			throw new RuntimeException('An unapproved service action was accepted.');
		} catch (FormError $unknown) {
			if ($unknown->status !== 422 || count($commands) !== $before) {
				throw new RuntimeException('The allowlist did not isolate the service owner.');
			}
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
