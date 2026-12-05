<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Diagnostics > Reboot, Halt System, Factory Defaults and Status > Filter Reload: commands, grants, refusals and page registration. */

use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\FactoryDefaults;
use FreeSense\Config\FactoryReset;
use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\Firewall\Activation\ApplyChanges;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Http\Diagnostics\FactoryDefaultsForm;
use FreeSense\Http\Diagnostics\PowerForm;
use FreeSense\Http\Diagnostics\PowerPage;
use FreeSense\Http\FormError;
use FreeSense\Http\Firewall\FilterReloadForm;
use FreeSense\Http\Firewall\FilterReloadPage;
use FreeSense\Http\ManagementRouter;
use FreeSense\Http\PageCatalog;
use FreeSense\System\CommandOutput;
use FreeSense\System\PowerControl;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/fixtures/TestPacketFilter.php';

function powerCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

function powerRefused(Closure $action, int $status, string $reason): FormError {
	try {
		$action();
	} catch (FormError $error) {
		powerCheck($error->status === $status && $error->reason === $reason, "Expected $status $reason, got {$error->status} {$error->reason}.");
		return $error;
	}
	throw new RuntimeException('The action was not refused.');
}

$dir = sys_get_temp_dir() . '/freesense-power-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
try {
	// PowerControl: the commands of console options 5 and 6.
	$ran = [];
	$power = new PowerControl(static function (array $argv) use (&$ran): CommandOutput {
		$ran[] = implode(' ', $argv);
		return new CommandOutput(0, '');
	});
	$power->reboot();
	$power->reboot('reroot');
	$power->halt();
	powerCheck($ran === ['/sbin/shutdown -r now', '/sbin/reboot -r', '/sbin/shutdown -p now'], 'Power commands: ' . json_encode($ran));
	try {
		$power->reboot('single');
		throw new LogicException('An unknown restart mode ran.');
	} catch (InvalidArgumentException) {}
	try {
		(new PowerControl(static fn(array $argv): CommandOutput => new CommandOutput(1, '')))->halt();
		throw new LogicException('A failed power request was reported as done.');
	} catch (RuntimeException) {}

	// Reboot and Halt: confirmed, authorized again under the lock, announced, then run.
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><system><hostname>fixture</hostname></system></freesense>');
	$allow = static fn(DOMDocument $document) => null;
	$deny = static fn(DOMDocument $document) => throw new FormError(403, 'forbidden', 'Denied fixture command.');
	$ran = [];
	$notices = [];
	$say = static function (string $subject) use (&$notices): void { $notices[] = $subject; };
	powerRefused(static fn() => PowerForm::Reboot->execute($store, ['mode' => 'normal', 'confirm' => false], $allow, $power, $say), 422, 'invalid_fields');
	powerRefused(static fn() => PowerForm::Reboot->execute($store, ['mode' => 'normal', 'confirm' => true], $deny, $power, $say), 403, 'forbidden');
	powerCheck($ran === [] && $notices === [], 'A refused request reached the power command or the notice.');
	$receipt = PowerForm::Reboot->execute($store, ['mode' => 'reroot', 'confirm' => true], $allow, $power, $say);
	powerCheck($ran === ['/sbin/reboot -r'] && $notices === ['The appliance is rebooting now'] && $receipt['message'] === 'The appliance is restarting.', 'Reboot.');
	powerRefused(static fn() => PowerForm::Reboot->execute($store, ['mode' => 'single', 'confirm' => true], $allow, $power, $say), 422, 'invalid_fields');
	$ran = [];
	$notices = [];
	$receipt = PowerForm::Halt->execute($store, ['confirm' => true], $allow, $power, $say);
	powerCheck($ran === ['/sbin/shutdown -p now'] && $notices === ['The appliance is shutting down now'] && str_contains($receipt['message'], 'shutting down'), 'Halt.');
	// A failing notice channel never blocks the power action.
	$ran = [];
	PowerForm::Halt->execute($store, ['confirm' => true], $allow, $power, static function (string $subject): never { throw new RuntimeException('SMTP down'); });
	powerCheck($ran === ['/sbin/shutdown -p now'], 'A notice failure blocked the halt.');
	powerRefused(static fn() => PowerForm::Halt->execute($store, ['confirm' => true], $allow,
		new PowerControl(static fn(array $argv): CommandOutput => new CommandOutput(1, '')), $say), 503, 'power_failed');
	powerCheck(PowerForm::Reboot->permission() === ApiPermission::RunReboot && PowerForm::Halt->permission() === ApiPermission::RunHalt
		&& FactoryDefaultsForm::Reset->permission() === ApiPermission::RunFactoryDefaults && FilterReloadForm::Reload->permission() === ApiPermission::RunFilterReload,
		'The grants of the four actions.');

	// Factory Defaults: nothing changes without the word, a matching and acceptable password and two ports.
	$marker = '<freesense format="2.0"><system><hostname>kept-marker</hostname></system></freesense>';
	$store->save($marker);
	$steps = [];
	$hash = '$2y$10$' . str_repeat('a', 53);
	$make = static function (array $ports) use (&$steps, $store, $hash): FactoryDefaults {
	return new FactoryDefaults(new FactoryReset($store), static fn(): array => $ports, static fn(string $password): string => $hash,
		static function () use (&$steps): bool { $steps[] = 'packages'; return true; }, static function () use (&$steps): bool { $steps[] = 'reboot'; return true; });
};
$good = ['password' => 'long-enough-password', 'passwordConfirm' => 'long-enough-password', 'phrase' => 'FACTORY RESET'];
	$before = $store->read();
	foreach ([
		[['phrase' => 'yes'] + $good, 'phrase'], [['passwordConfirm' => 'different-password'] + $good, 'passwordConfirm'], [['password' => 'short', 'passwordConfirm' => 'short'] + $good, 'password'],
	] as [$values, $field]) {
		$error = powerRefused(static fn() => FactoryDefaultsForm::Reset->execute($store, $values, $allow, $make(['em0', 'em1'])), 422, 'invalid_fields');
		powerCheck(array_key_exists($field, $error->fields), "The error names the field $field.");
	}
	powerRefused(static fn() => FactoryDefaultsForm::Reset->execute($store, $good, $deny, $make(['em0', 'em1'])), 403, 'forbidden');
	powerRefused(static fn() => FactoryDefaultsForm::Reset->execute($store, $good, $allow, $make(['lo0'])), 409, 'reset_refused');
	powerCheck($store->read() === $before && $steps === [], 'A refused reset changed something.');
	$plan = FactoryDefaultsForm::describe($make(['lo0', 'em0', 'em1']));
	powerCheck($plan['wan'] === 'em0' && $plan['lan'] === 'em1' && $plan['address'] === '192.168.1.1' && $plan['phrase'] === 'FACTORY RESET' && $plan['error'] === null, 'The plan names the ports.');
	powerCheck(FactoryDefaultsForm::describe($make(['lo0']))['error'] !== null, 'No port is a refusal with its reason.');
	$checks = 0;
	$before = $store->read();
	$revoked = static function (DOMDocument $doc) use (&$checks, $deny): void {
		if (++$checks > 1) $deny($doc);
	};
	powerRefused(static fn() => FactoryDefaultsForm::Reset->execute($store, $good, $revoked, $make(['em0', 'em1'])), 403, 'forbidden');
	powerCheck($checks === 2 && $store->read() === $before, 'Revocation during reset preparation prevents the replacement.');
	$receipt = FactoryDefaultsForm::Reset->execute($store, $good, $allow, $make(['em0', 'em1']));
	powerCheck($steps === ['packages', 'reboot'] && $receipt['rebooting'] === true && !str_contains($store->read(), 'kept-marker')
		&& str_contains($store->read(), 'em1'), 'The reset replaced the configuration: ' . json_encode($receipt) . json_encode($steps) . substr($store->read(), 0, 300));
	powerCheck(!str_contains(json_encode($receipt), 'long-enough-password'), 'The password was echoed.');

	// Filter Reload: loads the saved configuration through the engine and refuses without the grant or a compilable policy.
	$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces></freesense>');
	$policy = new StoredPolicy($store);
	$policy->replace($policy->read()['revision'], [['enabled' => true, 'action' => 'pass', 'source' => 'any', 'destination' => 'any']]);
	$kernel = new TestPacketFilter();
	$followed = 0;
	$engine = static function (ConfigurationStore $s) use (&$followed, $kernel, $dir): ApplyChanges {
	return new ApplyChanges($s, new PolicyActivation($s, new ActivationJournal($dir), $kernel), afterApply: static function () use (&$followed): void { $followed++; });
};
powerRefused(static fn() => FilterReloadForm::Reload->execute($store, [], $deny, $engine), 403, 'forbidden');
	powerCheck(!$kernel->native['enabled'] && $followed === 0, 'A refused reload loaded rules.');
	$page = (new FilterReloadPage())->read($store, $store->document(), '/api/v1/status/filter-reload')->packet();
	powerCheck(($page['body']['data']['compiled'] ?? null) === true || isset($page['body']['data']), 'The page reads.');
	$receipt = FilterReloadForm::Reload->execute($store, [], $allow, $engine);
	powerCheck($kernel->native['enabled'] && $followed === 1 && $receipt['message'] === 'The filter has been reloaded.' && $receipt['changed'] === false,
		'Reload: ' . json_encode($receipt));
	$loads = $kernel->loads;
	FilterReloadForm::Reload->execute($store, [], $allow, $engine);
	powerCheck($followed === 2 && $kernel->loads >= $loads, 'A second reload runs again.');

	// The pages are in the catalogue with their own grants and modules; the reads are served and refuse a different page grant.
	$catalog = PageCatalog::standard();
	foreach ([['/diagnostics/reboot', ApiPermission::RebootPage, '/assets/diagnostics/reboot.js'], ['/diagnostics/halt', ApiPermission::HaltPage, '/assets/diagnostics/halt.js'],
		['/diagnostics/factory-defaults', ApiPermission::FactoryDefaultsPage, '/assets/diagnostics/factory-defaults.js'],
		['/status/filter-reload', ApiPermission::FilterReloadPage, '/assets/status/filter-reload.js']] as [$path, $grant, $module]) {
		$match = $catalog->match($path);
		powerCheck($match !== null && $match->page->readGrant === $grant && $match->page->module === $module, "$path is registered.");
	}
	$read = (new PowerPage())->read($store, $store->document(), '/api/v1/diagnostics/reboot')->packet();
	powerCheck($read['body']['data']['modes'] === ['normal', 'reroot'], 'The reboot page offers its modes.');
	powerCheck((new PowerPage())->read($store, $store->document(), '/api/v1/diagnostics/other')->packet()['status'] === 404, 'An unknown path is a 404.');

	$secret = str_repeat('P', 43);
	$configuration = static fn(string $grant, string $scope): string => '<freesense format="2.0"><system><user><name>tester</name>'
		. '<priv>page-system-restapi-keys</priv><priv>' . $grant . '</priv></user></system><restapi><enable/>'
		. '<apitoken><username>tester</username><id>000000000001</id><scopes>' . $scope . '</scopes><hash>'
		. hash('sha256', $secret) . '</hash></apitoken></restapi></freesense>';
	$router = new ManagementRouter(dirname(__DIR__) . '/src/usr/local', $dir, '', '', 0);
	$request = static fn(string $path, string $method = 'GET', string $body = ''): array => ['HTTP_HOST' => '127.0.0.1:8080', 'SERVER_PORT' => 8080,
		'REMOTE_ADDR' => '127.0.0.1', 'REQUEST_METHOD' => $method, 'REQUEST_URI' => $path, 'HTTP_AUTHORIZATION' => 'Bearer fsk_000000000001_' . $secret];
	foreach ([['/api/v1/diagnostics/reboot', 'page-diagnostics-rebootsystem', 'diagnostics.reboot:read'],
		['/api/v1/diagnostics/halt', 'page-diagnostics-haltsystem', 'diagnostics.halt:read'],
		['/api/v1/diagnostics/factory-defaults', 'page-diagnostics-factorydefaults', 'diagnostics.factory-defaults:read'],
		['/api/v1/status/filter-reload', 'page-status-filterreloadstatus', 'status.filter-reload:read']] as [$path, $grant, $scope]) {
		$store->save($configuration($grant, $scope));
		$answer = $router->dispatch($request($path))->packet();
		powerCheck($answer['status'] === 200, "$path: the grant reads ({$answer['status']}).");
		$store->save($configuration('page-status-gateways', $scope));
		powerCheck($router->dispatch($request($path))->packet()['status'] === 403, "$path: another page grant is refused.");
	}
	// The write operation is offered with the write scope and the page grant, and never for another page's operation.
	$store->save($configuration('page-diagnostics-rebootsystem', 'diagnostics.reboot:write'));
	$forms = $router->dispatch($request('/api/v1/forms'))->packet();
	$operations = (array)($forms['body']['data']['operations'] ?? []);
	powerCheck($forms['status'] === 200 && isset($operations['rebootAppliance']) && !isset($operations['haltAppliance'])
		&& !isset($operations['resetFactoryDefaults']), 'The operations follow the grants: ' . implode(',', array_keys($operations)));
	$store->save($configuration('page-diagnostics-rebootsystem', 'diagnostics.reboot:read'));
	$forms = $router->dispatch($request('/api/v1/forms'))->packet();
	powerCheck(!isset(((array)($forms['body']['data']['operations'] ?? []))['rebootAppliance']), 'A read-only key sees no reboot operation.');
	echo "Power actions passed: reboot, halt, factory defaults and filter reload commands, grants and page registration.\n";
} finally {
	foreach (glob($dir . '/{,.}*', GLOB_BRACE) ?: [] as $entry) {
		if (is_file($entry)) unlink($entry);
	}
	foreach (glob($dir . '/*', GLOB_ONLYDIR) ?: [] as $sub) {
		foreach (glob($sub . '/{,.}*', GLOB_BRACE) ?: [] as $entry) { if (is_file($entry)) unlink($entry); }
		@rmdir($sub);
	}
	@rmdir($dir);
}
