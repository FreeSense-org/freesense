<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\PppServer\L2tpForm;
use FreeSense\Http\PageCatalog;
use FreeSense\Http\Interfaces\PppForm;
use FreeSense\Http\Interfaces\PppLogPage;
use FreeSense\Http\PppServer\PppoeServerForm;
use FreeSense\Http\Interfaces\PppPage;
use FreeSense\Http\ScalarInput;
use FreeSense\Network\Ppp\MobileProviders;
use FreeSense\Vpn\PppServer\PppLogs;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function formCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}
function formRefused(callable $run, int $status, ?string $field = null): void {
	try {
		$run();
	} catch (FormError $error) {
		formCheck($error->status === $status && ($field === null || isset($error->fields[$field])), "Expected $status/$field, got {$error->status}: " . json_encode($error->fields));
		return;
	}
	throw new RuntimeException("Expected a refused operation ($status).");
}

// Every descriptor passes the shared validator and fits its request budget.
foreach ([...PppForm::cases(), ...PppoeServerForm::cases(), ...L2tpForm::cases()] as $form) {
	$schema = $form->schema();
	foreach ($schema['fields'] as $name => $field) {
		ScalarInput::validateDescriptor($field);
		formCheck(is_bool($field['required'] ?? null), "{$form->value}.$name declares required.");
	}
	formCheck(FormInput::limits($schema)[0] === $schema['maxRequestBytes'], "{$form->value} request budget.");
}
$catalog = PageCatalog::standard();
foreach (['/interfaces/ppps', '/interfaces/ppps/edit', '/interfaces/ppps/edit/0', '/services/pppoe-server/edit/1', '/vpn/l2tp', '/vpn/l2tp/users', '/status/logs/vpn',
	'/assets/interfaces/ppps.js', '/assets/services/pppoe-server.js', '/assets/vpn/l2tp.js', '/assets/vpn/l2tp-users.js', '/assets/status/ppp-logs.js'] as $path) {
	formCheck($catalog->match($path) !== null, "The page catalogue routes $path.");
}
foreach (['ppps.js' => 'interfaces', 'pppoe-server.js' => 'services', 'l2tp.js' => 'vpn', 'l2tp-users.js' => 'vpn', 'ppp-logs.js' => 'status'] as $file => $area) {
	formCheck(is_file(dirname(__DIR__) . "/src/usr/local/www/assets/$area/$file"), "The module $file exists.");
}

$directory = rtrim(sys_get_temp_dir(), '/') . '/ppp-forms-' . bin2hex(random_bytes(6));
mkdir($directory, 0700);
try {
	$store = new ConfigurationStore($directory);
	$store->save('<freesense format="2.0"><system><hostname>fw</hostname></system><interfaces><wan><enable/><if>em0</if><ipaddr>dhcp</ipaddr><upstream4>dhcp</upstream4></wan>'
		. '<lan><enable/><if>em1</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan><opt1><enable/><if>em2</if><descr>Tenants</descr></opt1></interfaces></freesense>');
	$allow = static fn(DOMDocument $doc) => true;
	$deny = static function (): never { throw new FormError(403, 'forbidden', 'Denied.'); };
	$read = static fn(string $path, array $query = []) => (new PppPage())->read($store, $store->document(), $path, $query)->packet();
	$list = $read(PppForm::PATH)['body']['data'];
	$blank = array_map(static fn(array $f): mixed => $f['type'] === 'boolean' ? false : ($f['type'] === 'enum' ? $f['choices'][0] : ''), PppForm::fields());
	unset($blank['links'], $blank['password'], $blank['secret']);
	$created = PppForm::Create->execute($store, ['revision' => $list['revision'], 'type' => 'pppoe', 'links' => [['port' => 'em2']],
		'username' => 'u@isp', 'password' => 'pw'] + $blank, $allow);
	formCheck($created['id'] === '0', 'Create returns the new ptpid.');
	$editor = $read(PppForm::PATH . '/edit/0')['body']['data'];
	formCheck($editor['row']['device'] === 'pppoe0' && !str_contains(json_encode($editor), 'pw') && isset($editor['ports'], $editor['providers']),
		'The editor projection hides the password.');
	formRefused(fn() => PppForm::Edit->execute($store, ['revision' => $list['revision'], 'id' => '0', 'type' => 'pppoe', 'links' => [['port' => 'em2']]] + $blank, $allow), 409);
	formRefused(fn() => PppForm::Edit->execute($store, ['revision' => $created['revision'], 'id' => '0', 'type' => 'pppoe',
		'links' => [['port' => 'em2']], 'username' => ''] + $blank, $allow), 422, 'username');
	formRefused(fn() => PppForm::Remove->execute($store, ['revision' => $created['revision'], 'id' => '0'], $deny), 403);
	$removed = PppForm::Remove->execute($store, ['revision' => $created['revision'], 'id' => '0'], $allow);
	formCheck($read(PppForm::PATH)['body']['data']['rows'] === [], 'Remove deletes the unassigned link.');
	formCheck($read(PppForm::PATH . '/edit/7')['status'] === 404, 'An unknown PPP is 404.');

	// Connect and Disconnect of one interface (Status > Interfaces): only an interface that uses PPP, behind the manage grant.
	formRefused(fn() => PppForm::ConnectLink->execute($store, ['role' => 'lan'], $deny), 403);
	formRefused(fn() => PppForm::ConnectLink->execute($store, ['role' => 'lan'], $allow), 422, 'role');
	formRefused(fn() => PppForm::DisconnectLink->execute($store, ['role' => 'opt1'], $allow), 422, 'role');
	formCheck(PppForm::ConnectLink->path() === '/api/v1/interfaces/ppps/connect' && PppForm::DisconnectLink->path() === '/api/v1/interfaces/ppps/disconnect'
		&& PppForm::DisconnectLink->permission() === PppForm::Apply->permission(), 'The per-interface PPP commands share the apply grant.');

	// PPPoE server and L2TP through their forms.
	$servers = PppoeServerForm::listing($store->document())->packet()['body']['data'];
	formCheck(array_keys($servers['interfaces']) === ['wan', 'lan', 'opt1'], 'Server interface choices.');
	$server = PppoeServerForm::Create->execute($store, ['revision' => $servers['revision'], 'enable' => true, 'interface' => 'opt1', 'units' => 5, 'maxLogin' => 1,
		'localip' => '10.10.1.1', 'remoteip' => '10.10.0.0', 'subnet' => 24, 'paporchap' => 'chap', 'descr' => '', 'dns1' => '', 'dns2' => '', 'radiusEnable' => false,
		'radiusAccounting' => false, 'radiusBackup' => false, 'radiusNasIp' => '', 'radiusAcctUpdate' => '', 'radiusIssueIps' => false, 'radiusServer' => '',
		'radiusPort' => '', 'radiusAcctPort' => '', 'radiusServer2' => '', 'radiusPort2' => '', 'radiusAcctPort2' => '',
		'users' => [['username' => 'alice', 'password' => 'a1', 'ip' => '']]], $allow);
	formCheck($server['id'] === '1' && str_contains($store->read(), '<pppoeid>1</pppoeid>'), 'The PPPoE server is stored.');
	$l2tp = L2tpForm::settings($store->document())->packet()['body']['data'];
	$user = L2tpForm::CreateUser->execute($store, ['revision' => $l2tp['revision'], 'username' => 'zed', 'password' => 'z1', 'ip' => ''], $allow);
	formRefused(fn() => L2tpForm::CreateUser->execute($store, ['revision' => $user['revision'], 'username' => 'zed', 'password' => 'z2', 'ip' => ''], $allow), 422, 'username');
	L2tpForm::RemoveUser->execute($store, ['revision' => $user['revision'], 'id' => '0'], $allow);
	formCheck(L2tpForm::settings($store->document())->packet()['body']['data']['users'] === [], 'The L2TP user was removed.');
} finally {
	foreach (new DirectoryIterator($directory) as $file) {
		if ($file->isFile()) unlink($file->getPathname());
	}
	rmdir($directory);
}

// Logs: login records and service lines, newest first; unknown views are refused.
$logs = rtrim(sys_get_temp_dir(), '/') . '/ppp-logs-' . bin2hex(random_bytes(6));
mkdir($logs, 0700);
file_put_contents("$logs/vpn.log",
	"Nov 27 17:55:16 fw logger: INFO login,poes,10.10.0.5,alice\nNov 27 17:56:00 fw logger: INFO logout,poes,10.10.0.5,alice\nNov 27 17:57:00 fw logger: INFO login,l2tps,10.20.0.2,zed\n");
file_put_contents("$logs/poes.log", "Nov 27 17:55:15 fw poes[123]: [poes_l-0] PPPoE: connection successful\n");
$reader = new PppLogs($logs);
$logins = $reader->read('pppoe-logins');
formCheck(count($logins['rows']) === 2 && $logins['rows'][0]['action'] === 'logout' && $logins['rows'][1]['user'] === 'alice', 'PPPoE logins, newest first.');
formCheck($reader->read('l2tp-logins')['rows'][0]['ip'] === '10.20.0.2' && $reader->read('pppoe-service')['rows'][0]['process'] === 'poes'
	&& $reader->read('l2tp-service')['available'] === false && $reader->read('pppoe-logins', 500, 'logout')['rows'][0]['action'] === 'logout', 'Log views.');
try {
	$reader->read('system');
	throw new LogicException('An unknown log view was served.');
} catch (InvalidArgumentException) {
}
array_map('unlink', glob("$logs/*"));
rmdir($logs);
formCheck((new MobileProviders('/nonexistent'))->forQuery([]) === ['providers' => ['available' => false]], 'Without the provider package the picker is unavailable.');
echo "PPP forms: descriptors, page routes, PPP/PPPoE/L2TP commands, grants, log views and provider picker passed.\n";
