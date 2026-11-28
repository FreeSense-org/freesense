<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Auth\Accounts\{AccountDocument, AccountOs, AccountService, AdministratorAccount, BcryptHasher};
use FreeSense\Config\{ConfigurationDocument, ConfigurationStore, FirstBootProvisioning};
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';
require __DIR__ . '/AccountFakeSystem.php';

$checks = 0;
function admin(bool $result, string $message): void {
	global $checks;
	$checks++;
	if (!$result) {
		throw new RuntimeException($message);
	}
}
function adminThrown(Closure $fn): ?Throwable {
	try {
		$fn();
	} catch (Throwable $error) {
		return $error;
	}
	return null;
}

const FIXTURE_CONFIG = __DIR__ . '/fixtures/accounts/pinned-config.xml';
const PASSWORD = 'correct horse battery';
const OLD_ROOT_HASH = '$2y$04$rootrootrootrootrootrOabcdefghijklmnopqrstuvwxyz01234';

function adminEnv(?string $xml = null, ?int $cost = 4): array {
	$root = sys_get_temp_dir() . '/fb-admin-' . bin2hex(random_bytes(4));
	mkdir($root . '/cfg', 0700, true);
	if ($xml !== null) {
		file_put_contents($root . '/cfg/config.xml', $xml);
	}
	$system = new AccountFakeSystem($root . '/os');
	$system->users['root'] = ['name' => 'root', 'hash' => OLD_ROOT_HASH, 'uid' => '0', 'gid' => '0', 'comment' => 'Charlie &', 'home' => '/root', 'shell' => '/bin/sh'];
	$store = new ConfigurationStore($root . '/cfg');
	$store->initialize();
	$hasher = $cost === null ? new BcryptHasher() : new BcryptHasher($cost);
	$service = new AccountService($store, new AccountOs($system->run(), $root . '/os'), $hasher, null, static fn(): int => 1_800_000_000);
	return ['root' => $root, 'store' => $store, 'system' => $system, 'service' => $service,
		'config' => static fn(): string => file_get_contents($root . '/cfg/config.xml')];
}

function adminUser(string $xml, string $uid = '0'): ?array {
	foreach ((new AccountDocument(ConfigurationDocument::parse($xml)))->users() as $user) {
		if ($user['uid'] === $uid) {
			return $user;
		}
	}
	return null;
}

function everything(array $env): string {
	return $env['config']() . json_encode($env['system']->log) . json_encode($env['system']->stdin) . json_encode($env['system']->state());
}

/* ---- 1. the default configuration ---- */
$fresh = ConfigurationDocument::parse(ConfigurationStore::INITIAL_XML);
$accounts = new AccountDocument($fresh);
$users = $accounts->users();
admin(count($users) === 1 && $users[0]['name'] === 'admin' && $users[0]['uid'] === '0' && $users[0]['scope'] === 'system'
	&& $users[0]['hash'] === '' && !$users[0]['disabled'], 'default administrator: admin, uid 0, system scope, no password');
$groups = array_column($accounts->groups(), null, 'name');
admin(array_keys($groups) === ['all', 'admins'] && $groups['all']['gid'] === '1998' && $groups['admins']['gid'] === '1999'
	&& $groups['admins']['members'] === ['0'] && $groups['admins']['priv'] === ['page-all'] && $groups['all']['scope'] === 'system', 'default groups');
admin($accounts->counter('nextuid') === '2000' && $accounts->counter('nextgid') === '2000', 'default id counters');
admin(!str_contains(ConfigurationStore::INITIAL_XML, 'hash') && !str_contains(ConfigurationStore::INITIAL_XML, 'password'), 'no credential material in the default');
admin(AdministratorAccount::state($fresh) === 'locked', 'fresh state is locked');
admin(in_array('page-all', $accounts->snapshot()->holder('admin')->privileges, true) || $accounts->snapshot()->holder('admin')->uid === '0',
	'admin holds the full privilege scope');
$env = adminEnv();
admin($env['config']() === ConfigurationStore::INITIAL_XML, 'initialize writes the default');

/* ---- 2. a locked administrator is not an OS account; groups sync ---- */
$env['service']->synchronizeAccounts();
admin(!isset($env['system']->users['admin']) && $env['system']->users['root']['hash'] === OLD_ROOT_HASH, 'locked admin creates no OS login and leaves root alone');
admin(count($env['system']->groups) === 2, 'the default groups reach the OS');

/* ---- 3. set the password (the default bcrypt cost is 12) ---- */
$env = adminEnv(null, null);
$result = $env['service']->resetAdministratorPassword(PASSWORD);
$user = adminUser($env['config']());
admin(str_starts_with($user['hash'], '$2y$12$') && password_verify(PASSWORD, $user['hash']) && !password_verify('wrong password', $user['hash']),
	'bcrypt cost 12, verifies with password_verify');
admin(AdministratorAccount::state($env['store']->document()) === 'set' && $user['session'] !== '', 'state set, session generation issued');
admin($env['system']->users['root']['hash'] === $user['hash'] && isset($env['system']->users['admin']), 'config and OS agree');
admin(!str_contains(everything($env), PASSWORD) && !str_contains(json_encode($result), PASSWORD), 'plaintext never in config, commands, stdin or result');
admin(str_starts_with(implode("\n", $env['system']->stdin), '$2y$12$') || in_array($user['hash'], $env['system']->stdin, true), 'only the hash is handed to pw');

/* ---- 4. pinned round trip: other users, elements and hashes stay ---- */
$pinned = file_get_contents(FIXTURE_CONFIG);
$env = adminEnv($pinned);
$before = adminUser($pinned);
$env['service']->resetAdministratorPassword(PASSWORD);
$after = $env['config']();
$new = adminUser($after);
admin($new['hash'] !== $before['hash'] && password_verify(PASSWORD, $new['hash']) && $new['name'] === 'admin' && $new['priv'] === $before['priv'],
	'pinned administrator takes the new hash');
admin(adminUser($after, '2000')['hash'] === adminUser($pinned, '2000')['hash'] && str_contains($after, '<keepme flag="x">kept</keepme>')
	&& str_contains($after, '<customsettings/>') && str_contains($after, '<webguicss>pfSense.css</webguicss>')
		&& str_contains($after, 'Allow LAN & more'), 'unrelated users and elements survive');
admin(AdministratorAccount::state(ConfigurationDocument::parse($after)) === 'set', 'round trip parses and reads back');
// A disabled, expired, renamed-group administrator is brought back by recovery.
$broken = str_replace('<uid>0</uid>', '<uid>0</uid><disabled></disabled><expires>01/01/2001</expires>', $pinned);
$env = adminEnv($broken);
admin(AdministratorAccount::state($env['store']->document()) === 'disabled', 'disabled is reported');
$env['service']->resetAdministratorPassword(PASSWORD);
$fixed = adminUser($env['config']());
admin(!$fixed['disabled'] && $fixed['expires'] === '' && AdministratorAccount::state($env['store']->document()) === 'set', 'recovery enables the account');
// A missing administrator is restored with its groups.
$gone = preg_replace('#<user>\s*<name>admin</name>.*?</user>#s', '', $pinned, 1);
admin(adminUser($gone) === null, 'fixture without administrator');
$env = adminEnv($gone);
admin(AdministratorAccount::state($env['store']->document()) === 'missing', 'missing is reported');
$env['service']->resetAdministratorPassword(PASSWORD);
$restored = adminUser($env['config']());
$groups = array_column((new AccountDocument($env['store']->document()))->groups(), null, 'name');
admin($restored['name'] === 'admin' && $restored['scope'] === 'system' && in_array('0', $groups['admins']['members'], true)
	&& in_array('page-all', $groups['admins']['priv'], true) && adminUser($env['config'](), '2000') !== null, 'missing administrator restored, others kept');

/* ---- 5. policy refusals leave everything alone ---- */
$env = adminEnv();
foreach (['short', 'admin', str_repeat('x', 73), "bad\0password!!", "\xff\xfeinvalid-utf8"] as $bad) {
	$error = adminThrown(fn() => $env['service']->resetAdministratorPassword($bad));
	admin($error instanceof InvalidField && $error->field === 'new' && !str_contains($error->getMessage(), $bad), 'policy refuses ' . strlen($bad) . ' bytes without echoing it');
}
admin($env['config']() === ConfigurationStore::INITIAL_XML && $env['system']->log === []
	&& AdministratorAccount::state($env['store']->document()) === 'locked', 'refusals change nothing');

/* ---- 6. interrupted writes ---- */
foreach (['useradd', 'usermod'] as $failure) {
	$env = adminEnv($pinned);
	$bytes = $env['config']();
	$osBefore = $env['system']->state();
	$env['system']->failOn = $failure === 'usermod' ? 'usermod -q -n root' : 'useradd';
	$error = adminThrown(fn() => $env['service']->resetAdministratorPassword(PASSWORD));
	admin($error !== null && !str_contains($error->getMessage(), PASSWORD), "OS $failure failure is reported without the password");
	$env['system']->failOn = null;
	admin($env['config']() === $bytes && $env['system']->users['root']['hash'] === OLD_ROOT_HASH && !str_contains(everything($env), PASSWORD)
		&& !isset($env['system']->users['admin']), "OS $failure failure leaves configuration and accounts as they were");
	$env['service']->resetAdministratorPassword(PASSWORD);
	admin(password_verify(PASSWORD, adminUser($env['config']())['hash']), 'a retry succeeds');
}

/* ---- 7. recovery revokes the administrator's keys, not other users' ---- */
$env = adminEnv($pinned);
$env['service']->resetAdministratorPassword(PASSWORD);
$xpath = new DOMXPath($env['store']->document());
admin($xpath->evaluate("count(/freesense/restapi/apitoken[username='admin'])") === 0.0
	&& $xpath->evaluate("count(/freesense/restapi/apitoken[username='ops'])") === 1.0, 'admin keys and session keys revoked, other users keep theirs');
$sessions = str_replace('</restapi>', '<apitoken><id>sess00000000000003</id><username>admin</username><session/><expires>1900000000</expires></apitoken></restapi>', $pinned);
$env = adminEnv($sessions);
$env['service']->resetAdministratorPassword(PASSWORD);
admin((new DOMXPath($env['store']->document()))->evaluate("count(/freesense/restapi/apitoken[username='admin'])") === 0.0, 'session keys end too');

/* ---- 8. installer hash: applied once, removed from the handoff ---- */
$hash = password_hash('installer chosen secret', PASSWORD_BCRYPT, ['cost' => 10]);
admin(AdministratorAccount::validHash($hash), 'a cost 10 bcrypt hash is accepted');
foreach ([password_hash('x', PASSWORD_BCRYPT, ['cost' => 4]), 'installer chosen secret', substr($hash, 0, 59), $hash . "\n", '$6$salt$abc'] as $invalid) {
	admin(!AdministratorAccount::validHash($invalid), 'refused as installer hash');
}
if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
	$collector = IfconfigFixture::collector(static fn(): string => "em0: flags=1<UP> mtu 1500\n");
	$give = static function (array $env, string $content, bool $lan = true): string {
		$dir = $env['root'] . '/cfg';
		mkdir("$dir/provision-pending", 0700);
		file_put_contents("$dir/provision-pending/admin_password_hash", $content);
		chmod("$dir/provision-pending/admin_password_hash", 0600);
		if ($lan) {
			file_put_contents("$dir/provision-pending/lan", 'em0');
			chmod("$dir/provision-pending/lan", 0600);
		}
		return $dir;
	};
	$env = adminEnv();
	$dir = $give($env, $hash);
	$syncs = 0;
	$job = new FirstBootProvisioning($dir, $env['store'], $collector, function () use (&$syncs, $env): void {
		$syncs++;
		if ($syncs === 1) {
			throw new RuntimeException('simulated power loss before the OS is synchronized');
		}
		$env['service']->synchronizeAccounts();
	});
	admin(adminThrown($job->consume(...)) !== null && is_dir("$dir/provision-applying") && !file_exists("$dir/provision-complete"),
		'an interrupted first boot keeps the handoff for the retry');
	$job->consume();
	$config = $env['config']();
	admin(adminUser($config)['hash'] === $hash && password_verify('installer chosen secret', adminUser($config)['hash']),
		'first boot applies the hash, verified with password_verify');
	admin($env['system']->users['root']['hash'] === $hash && $syncs === 2, 'OS synchronized on the retry');
	admin(!is_dir("$dir/provision-applying") && !is_dir("$dir/provision-pending"), 'handoff directory removed');
	$receipt = file_get_contents("$dir/provision-complete");
	admin(json_decode($receipt, true) === ['lan_applied' => true, 'fleet_pending' => false, 'admin_password_applied' => true]
		&& !str_contains($receipt, $hash), 'receipt carries no hash');
	$leftover = '';
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS)) as $file) {
		if ($file->getFilename() !== 'config.xml' && !str_contains($file->getFilename(), 'history')) {
			$leftover .= file_get_contents($file->getPathname());
		}
	}
	admin(!str_contains($leftover, $hash), 'no copy of the hash outside the configuration and its history');
	$job->consume();
	admin($env['config']() === $config, 'a second run changes nothing');

	foreach (['plaintext' => 'installer chosen secret', 'cost4' => password_hash('x', PASSWORD_BCRYPT, ['cost' => 4])] as $label => $content) {
		$env = adminEnv();
		$dir = $give($env, $content);
		$error = adminThrown((new FirstBootProvisioning($dir, $env['store'], $collector, static fn() => null))->consume(...));
		admin($error !== null && $env['config']() === ConfigurationStore::INITIAL_XML && !str_contains($error->getMessage(), $content), "$label hash refused, configuration untouched");
	}
	$env = adminEnv();
	$dir = $give($env, $hash);
	admin(adminThrown((new FirstBootProvisioning($dir, $env['store'], $collector))->consume(...)) !== null
		&& $env['config']() === ConfigurationStore::INITIAL_XML, 'a hash without an account service is refused');
	$env = adminEnv();
	$dir = $give($env, $hash, false);
	(new FirstBootProvisioning($dir, $env['store'], $collector, static fn() => $env['service']->synchronizeAccounts()))->consume();
	admin(adminUser($env['config']())['hash'] === $hash && (new DOMXPath($env['store']->document()))
		->evaluate('count(/freesense/interfaces/lan/if)') === 0.0, 'hash alone, without LAN');
} else {
	echo "(first-boot handoff checks need root; skipped)\n";
}

echo "FirstBootAdminTest: $checks checks passed\n";
