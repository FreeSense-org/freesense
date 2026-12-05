<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* The service registry: which commands each service runs, how its state is read, and that an action counts only when the state follows. */

use FreeSense\Auth\ApiIdentity;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\CommandOutput;
use FreeSense\Web\DashboardLayout;
use FreeSense\System\ServiceCatalog;
use FreeSense\System\ServiceController;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function catalogCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

// Every service has a status command and offers start and stop; restart is a stop and a start unless its owner restarts itself.
foreach (ServiceCatalog::ids() as $id) {
	$service = ServiceCatalog::describe($id);
	catalogCheck(str_starts_with(ServiceCatalog::status($id)[0], '/') && $service['actions'] !== [], "$id has a status command and an action.");
	foreach ($service['actions'] as $action) {
		catalogCheck(ServiceCatalog::commands($id, $action) !== [], "$id offers $action without a command.");
		foreach (ServiceCatalog::commands($id, $action) as $argv) {
			catalogCheck(array_all($argv, static fn(string $part): bool => $part !== '' && !str_contains($part, "\0")), "$id: a command part is unsafe.");
		}
	}
}
catalogCheck(ServiceCatalog::commands('radvd', 'restart') === [['/usr/local/sbin/freesense-ra', 'stop'], ['/usr/local/sbin/freesense-ra', 'start']], 'radvd restarts as stop and start.');
catalogCheck(ServiceCatalog::commands('sshd', 'restart') === [['/usr/sbin/service', 'sshd', 'onerestart']], 'sshd restarts through rc.');
catalogCheck(ServiceCatalog::commands('openvpn', 'restart') === [['/usr/local/sbin/freesense-openvpn', 'apply', 'force']], 'OpenVPN restarts every instance.');
catalogCheck(ServiceCatalog::commands('ppp', 'stop') === [] && ServiceCatalog::describe('ppp')['actions'] === ['start', 'restart'], 'PPP has no stop-all.');
foreach (['nope' => 'start', 'sshd' => 'reload'] as $id => $action) {
	try {
		ServiceCatalog::commands($id, $action);
		throw new LogicException("$id $action was accepted.");
	} catch (InvalidArgumentException) {}
}

// States: running, stopped, disabled (nothing configured), degraded (some instances down) and unavailable for anything unclear.
$state = static fn(string $id, int $code, string $text): string => ServiceCatalog::state($id, new CommandOutput($code, $text));
catalogCheck($state('ipsec', 0, "IPsec running.\n") === 'running' && $state('ipsec', 1, "IPsec stopped.\n") === 'stopped' && $state('ipsec', 0, "IPsec stopped.\n") === 'unavailable', 'IPsec phrases.');
catalogCheck($state('resolver', 0, 'Resolver stopped.') === 'stopped' && $state('resolver', 1, 'Resolver stopped.') === 'unavailable', 'The resolver reports stopped with exit 0.');
catalogCheck($state('sshd', 0, '') === 'running' && $state('sshd', 1, '') === 'stopped' && $state('sshd', 2, '') === 'unavailable', 'rc status codes.');
catalogCheck($state('radvd', 0, '{"running":true}') === 'running' && $state('radvd', 1, '{"running":false}') === 'stopped' && $state('radvd', 0, '{"running":false}') === 'unavailable', 'radvd JSON.');
catalogCheck($state('openvpn', 0, '{"servers":[],"peers":[],"clients":[]}') === 'disabled', 'No OpenVPN instance is disabled, not stopped.');
catalogCheck($state('openvpn', 0, json_encode(['servers' => [['running' => false]], 'peers' => [], 'clients' => []])) === 'stopped', 'All OpenVPN instances down.');
catalogCheck($state('openvpn', 0, json_encode(['servers' => [['running' => true]], 'peers' => [['link' => null]], 'clients' => []])) === 'degraded', 'One OpenVPN instance down.');
catalogCheck($state('ppp', 0, json_encode(['links' => [], 'servers' => []])) === 'disabled' && $state('ppp', 0, json_encode(['links' => [['running' => false]]])) === 'stopped', 'PPP states.');
catalogCheck($state('ppp', 1, '{"links":[]}') === 'unavailable' && $state('filterlog', 0, 'not json') === 'unavailable', 'Garbage is unavailable.');

// The controller: runs the owner commands inside a time limit, then reads the state back.
$log = [];
$up = ['sshd' => false];
$run = static function (array $argv) use (&$log, &$up): CommandOutput {
	$log[] = implode(' ', array_slice($argv, 0, 5) === ['/usr/bin/timeout', '-f', '-k', '5', '90'] ? array_slice($argv, 5) : $argv);
	$last = end($log);
	if (str_ends_with($last, 'sshd onestart') || str_ends_with($last, 'sshd onerestart')) $up['sshd'] = true;
	if (str_ends_with($last, 'sshd onestop')) $up['sshd'] = false;
	return str_contains($last, 'onestatus') ? new CommandOutput($up['sshd'] ? 0 : 1, '') : new CommandOutput(0, '');
};
$controller = new ServiceController($run);
catalogCheck($controller->control('sshd', 'start') === 'running' && $log[0] === '/usr/sbin/service sshd onestart', 'Start runs the owner command: ' . json_encode($log));
catalogCheck($controller->control('sshd', 'restart') === 'running', 'Restart.');
catalogCheck($controller->control('sshd', 'stop') === 'stopped', 'Stop.');
catalogCheck($controller->control('sshd', 'stop') === 'stopped', 'A stop of a stopped service is no failure.');
// A command that exits 0 but leaves the service in the wrong state is a failure; so is a failing start.
$stuck = new ServiceController(static fn(array $argv): CommandOutput => new CommandOutput(str_contains(implode(' ', $argv), 'onestatus') ? 1 : 0, ''));
foreach ([[$stuck, 'sshd', 'start'], [new ServiceController(static fn(array $argv): CommandOutput => new CommandOutput(1, '')), 'sshd', 'restart']] as [$object, $id, $action]) {
	try {
		$object->control($id, $action);
		throw new LogicException("$id $action did not fail.");
	} catch (RuntimeException) {}
}
foreach ([['nope', 'start'], ['ppp', 'stop'], ['sshd', 'halt']] as [$id, $action]) {
	$before = count($log);
	try {
		$controller->control($id, $action);
		throw new LogicException("$id $action was accepted.");
	} catch (InvalidArgumentException) {}
	catalogCheck(count($log) === $before, 'A refused action ran a command.');
}
// The dashboard widget follows the Status > Services grant.
$directory = sys_get_temp_dir() . '/fs-services-widget-' . bin2hex(random_bytes(6));
mkdir($directory, 0700);
try {
	$store = new ConfigurationStore($directory);
	$secret = str_repeat('W', 43);
	$identity = static function (string $grant) use ($store, $secret): ApiIdentity {
		$store->save('<freesense format="2.0"><system><user><name>example</name><uid>64</uid><priv>page-dashboard-all</priv><priv>' . $grant . '</priv>'
			. '<priv>page-system-restapi-keys</priv></user></system><restapi><enable/><apitoken><id>000000000001</id><username>example</username><hash>'
			. hash('sha256', $secret) . '</hash><scopes>status.services:read</scopes></apitoken></restapi></freesense>');
		return ApiIdentity::authenticate($store->document(), 'Bearer fsk_000000000001_' . $secret, time()) ?? throw new RuntimeException('Fixture identity unavailable.');
	};
	catalogCheck(isset(DashboardLayout::CATALOGUE['services']) && DashboardLayout::CATALOGUE['services']['sizes'] === ['sm', 'md', 'lg'], 'The widget is in the catalogue.');
	catalogCheck(isset((new DashboardLayout($directory, $identity('page-status-services')))->read()['catalogue']['services']), 'The grant offers the widget.');
	catalogCheck(!isset((new DashboardLayout($directory, $identity('page-status-gateways')))->read()['catalogue']['services']), 'Another grant must not offer the widget.');
} finally {
	foreach (glob($directory . '/*') ?: [] as $file) if (is_file($file)) unlink($file);
	rmdir($directory);
}
echo "Service catalog passed: commands, states and verified actions.\n";
