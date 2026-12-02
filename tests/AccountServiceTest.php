<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Auth\Accounts\{AccountOs, AccountRefused, AccountService, BcryptHasher, OsGroup, OsPlan, OsUser, PrivilegeCatalog, PrivilegeHolder, SshKeyRules};
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\Certificates\{KeySpec, OpenSslOperations, PkiSection, Subject};
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/AccountFakeSystem.php';

$checks = 0;
function verify(bool $result, string $message): void {
	global $checks;
	$checks++;
	if (!$result) {
		throw new RuntimeException($message);
	}
}
function thrown(Closure $fn): ?Throwable {
	try {
		$fn();
	} catch (Throwable $error) {
		return $error;
	}
	return null;
}
function refusedWith(Closure $fn, int $status): bool {
	$error = thrown($fn);
	return $error instanceof AccountRefused && $error->status() === $status;
}
function invalidAt(Closure $fn, string $field): bool {
	$error = thrown($fn);
	return $error instanceof InvalidField && $error->field === $field;
}

const KEY_A = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f';
const KEY_B = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g';
const FIXTURE = __DIR__ . '/fixtures/accounts/pinned-config.xml';

function environment(): array {
	$root = sys_get_temp_dir() . '/accounts-' . bin2hex(random_bytes(4));
	mkdir($root . '/cfg', 0700, true);
	copy(FIXTURE, $root . '/cfg/config.xml');
	$system = new AccountFakeSystem($root . '/os');
	$system->users['ops'] = ['name' => 'ops', 'hash' => '$2y$12$g1flWm3HB2VxHlhFaWWNme/HoeG1bnG3hXBocpgkcVBwra3jCeAAO', 'uid' => '2000', 'gid' => '65534',
		'comment' => 'Ops Engineer', 'home' => '/home/ops', 'shell' => '/bin/tcsh'];
	mkdir($root . '/os/home/ops/.ssh', 0700, true);
	file_put_contents($root . '/os/home/ops/.ssh/authorized_keys', KEY_A . " ops@example.test\n");
	$system->groups['2100'] = ['name' => 'operators', 'members' => 'ops'];
	$store = new ConfigurationStore($root . '/cfg');
	$service = new AccountService($store, new AccountOs($system->run(), $root . '/os'), new BcryptHasher(4), null, static fn(): int => 1_800_000_000);
	return ['root' => $root, 'system' => $system, 'store' => $store, 'service' => $service,
		'config' => static fn(): string => file_get_contents($root . '/cfg/config.xml')];
}

function holder(array $env, string $name): PrivilegeHolder {
	return (new FreeSense\Auth\Accounts\AccountDocument($env['store']->document()))->snapshot()->holder($name);
}

function userInput(array $env, array $over = []): array {
	return array_replace(['revision' => $env['service']->users(holder($env, 'admin'))['revision'], 'existing' => '', 'name' => 'nina', 'fullName' => 'Nina Test',
		'descr' => '', 'password' => 'correct horse', 'passwordConfirm' => 'correct horse', 'expires' => '', 'disabled' => false, 'groups' => [],
		'authorizedKeys' => ''], $over);
}

function rev(array $env): string {
	return $env['service']->users(holder($env, 'admin'))['revision'];
}

/* ---- pure pieces ---- */
verify(AccountOs::shellFor(['user-shell-access'], false, '2000') === ['/bin/tcsh', false], 'shell access shell');
verify(AccountOs::shellFor(['page-all'], false, '2000') === ['/bin/tcsh', false], 'page-all shell');
verify(AccountOs::shellFor(['user-copy-files-chroot', 'user-copy-files'], false, '2000') === ['/usr/local/sbin/scponlyc', false], 'chroot scp first');
verify(AccountOs::shellFor(['user-copy-files'], false, '2000') === ['/usr/local/bin/scponly', false], 'scp');
verify(AccountOs::shellFor(['user-ssh-tunnel'], false, '2000') === ['/usr/local/sbin/ssh_tunnel_shell', false], 'tunnel');
verify(AccountOs::shellFor(['user-ipsec-xauth-dialin'], false, '2000') === ['/sbin/nologin', false], 'xauth keeps unlocked');
verify(AccountOs::shellFor(['page-firewall'], false, '2000') === ['/sbin/nologin', true], 'no login privilege locks');
verify(AccountOs::shellFor(['user-shell-access'], true, '2000') === ['/sbin/nologin', true], 'inactive locks');
verify(AccountOs::shellFor([], true, '0') === ['/etc/rc.initial', false], 'uid 0 never locked');
verify(AccountOs::comment("a:b!c@d\x01e") === 'a b c de', 'comment separators stripped');

$ssh = new SshKeyRules();
verify($ssh->normalize("# note\n" . KEY_A . " me@x\r\n\r\n" . KEY_B . "\n") === KEY_A . " me@x\n" . KEY_B . "\n", 'keys normalised');
foreach ([
	'command="id" ' . KEY_A, 'ssh-ed25519 !!!', 'ssh-rsa ' . substr(KEY_A, 12), 'ssh-dss AAAA', KEY_A . "\n" . KEY_A, KEY_A . " bad\x07comment",
] as $bad) {
	verify(thrown(fn() => $ssh->normalize($bad)) instanceof InvalidArgumentException, 'bad key accepted: ' . substr($bad, 0, 20));
}
verify($ssh->count(KEY_A . "\n\n# c\n" . KEY_B) === 2, 'key count');

$hasher = new BcryptHasher(4);
$hash = $hasher->hash('secret-value');
verify(str_starts_with($hash, '$2y$04$') && $hasher->verify('secret-value', $hash) && !$hasher->verify('other', $hash) && !$hasher->verify('x', ''), 'bcrypt boundary');
verify((new BcryptHasher())->verify('fixture-admin-pass', '$2y$12$Ju64uC4Ktd5eO8FhswTZ/.U/h1Q/yWPfdpmNGMRYBVL0G7Mt3dPV.'), 'pinned bcrypt hash verifies');

$catalog = PrivilegeCatalog::standard([['grant' => 'page-packages-demo', 'title' => 'Demo']]);
foreach (ApiPermission::cases() as $case) {
	$covered = false;
	foreach ($catalog->ids() as $id) {
		$covered = $covered || $case->permits([$id], [], false);
	}
	verify($covered, "ApiPermission {$case->name} has no privilege in the catalogue");
}
verify($catalog->known('page-packages-demo') && !$catalog->known('page-nonsense') && $catalog->label('page-nonsense') === 'page-nonsense'
	&& $catalog->describe('page-nonsense')['known'] === false && isset($catalog->describe('user-shell-access')['warning']), 'catalogue lookups');
$ops = new PrivilegeHolder('ops', '2000', ['page-firewall-rules']);
$held = array_column(array_filter($catalog->assignable($ops), static fn(array $row): bool => $row['held']), 'id');
verify($held === ['page-firewall-rules'], 'held flag follows the caller');
verify(array_sum(array_map(static fn(array $r): int => (int)$r['held'], $catalog->assignable(new PrivilegeHolder('root', '0', [])))) === count(
	$catalog->ids()), 'superuser holds all');

$a = new OsUser('a', '2000', 'A', '/bin/tcsh', '/home/a', false, 'h', '');
$plan = OsPlan::between(['2000' => $a, '2001' => $a], ['2000' => new OsUser('b', '2000', 'A', '/bin/tcsh', '/home/b', false, 'h', ''), '2002' => $a],
	['1' => new OsGroup('g', '1', false, [])], ['1' => new OsGroup('g', '1', false, []), '2' => new OsGroup('h', '2', false, ['a'])]);
verify(count($plan->deletedUsers) === 1 && count($plan->changedUsers) === 2 && $plan->deletedGroups === [] && count($plan->changedGroups) === 1, 'plan diff');
verify(OsPlan::between([], [], [], [])->empty(), 'empty plan');
ob_start();
var_dump(new OsUser('a', '2000', 'A', '/bin/tcsh', '/home/a', false, 'SECRETHASH', ''));
verify(!str_contains(ob_get_clean() . print_r(new OsUser('a', '2000', 'A', '/bin/tcsh', '/home/a', false, 'SECRETHASH', ''), true), 'SECRETHASH'), 'hash hidden from dumps');

// The service accounts are not the account manager's, even where an older install gave their group a managed ID.
$env = environment();
$env['system']->groups['2000'] = ['name' => 'fscgi', 'members' => ''];
$env['system']->persist();
$os = new AccountOs($env['system']->run(), $env['root'] . '/os');
verify(!isset($os->inventory()[1]['2000']) && isset($os->inventory()[1]['2100']), 'service group left out of the inventory');
verify($os->foreign('fscgi', true), 'a configuration cannot claim a service group');
verify(thrown(fn() => $os->apply(OsPlan::between([], [], [], ['2000' => new OsGroup('labgroup', '2000', false, [])]))) instanceof RuntimeException
	&& $env['system']->groups['2000']['name'] === 'fscgi', 'a service group is never renamed');
$script = file_get_contents(dirname(__DIR__) . '/src/usr/local/libexec/freesense-management-account');
verify(str_contains($script, 'pw groupadd -n "$name" -g "$(free_id)"') && str_contains($script, '[ "$gid" -ge 1998 ]'), 'service IDs stay below the managed range');

/* ---- reads ---- */
$env = environment();
$service = $env['service'];
$admin = holder($env, 'admin');
$list = $service->users($admin);
verify(array_column($list['users'], 'name') === ['admin', 'legacy', 'ops'], 'users sorted');
$byName = array_column($list['users'], null, 'name');
verify($byName['ops']['fullName'] === 'Ops Engineer' && $byName['ops']['groups'] === ['operators'] && $byName['ops']['apiKeys'] === 1
	&& $byName['legacy']['disabled'] === true && $byName['admin']['scope'] === 'system', 'user rows');
verify($byName['admin']['canEdit'] && !$byName['admin']['canDelete'] && $byName['ops']['canDelete'], 'admin cannot be deleted, ops can');
// Only the packaged shells some account really gets are named, so a fresh appliance shows no notice.
verify($list['shellPrograms'] === [], 'no account uses a packaged shell');
$detail = $service->user($admin, 'ops');
verify($detail['authorizedKeys'] === 1 && $detail['directPrivileges'] === ['page-dashboard-all', 'user-shell-access'], 'user detail');
$sources = array_values(array_unique(array_column($detail['privileges'], 'source')));
verify($sources === ['direct', 'operators'], 'privilege sources');
verify(!array_key_exists('hash', $detail) && !str_contains(json_encode([$list, $detail, $service->groups($admin), $service->group($admin, 'admins')]), '$2y$')
	&& !str_contains(json_encode($list), '$6$'), 'no hash is ever returned');
verify(thrown(fn() => $service->user($admin, 'nobody')) instanceof OutOfBoundsException, 'unknown user');
$groups = $service->groups($admin);
$groupRows = array_column($groups['groups'], null, 'name');
verify(array_keys($groupRows) === ['admins', 'all', 'operators'] && $groupRows['all']['members'] === ['admin', 'legacy', 'ops'] && $groupRows['operators']['members'] === ['ops']
	&& !$groupRows['all']['canDelete'] && $groupRows['operators']['canDelete'], 'group rows');
verify($service->group($admin, 'operators')['gid'] === '2100' && count($service->privileges($admin)) === count(PrivilegeCatalog::standard()->ids()), 'group detail and catalogue');

/* ---- compatibility: the pinned fixture, one edit, everything else byte for byte ---- */
$before = ($env['config'])();
$edit = userInput($env, ['existing' => 'ops', 'name' => 'ops', 'fullName' => 'Ops Engineer II', 'password' => '', 'passwordConfirm' => '',
	'groups' => ['operators'], 'authorizedKeys' => KEY_A . " ops@example.test\n"]);
$result = $service->saveUser($admin, $edit);
$after = ($env['config'])();
/* The shared ConfigurationStore serialises an empty element as <x/> (libxml); <x></x> and <x/> are the same XML, so compare modulo that spelling only. */
function canonical(string $xml): string {
	return preg_replace('~<([A-Za-z0-9_-]+)></\1>~', '<$1/>', $xml);
}
function section(string $xml, string $tag): string {
	preg_match('~<' . $tag . '>.*?</' . $tag . '>|<' . $tag . '/>~s', canonical($xml), $m);
	return $m[0] ?? '';
}
foreach (['interfaces', 'filter', 'restapi', 'syslog', 'version'] as $tag) {
	verify(section($before, $tag) !== '' && section($before, $tag) === section($after, $tag), "section {$tag} changed");
}
foreach (['hostname', 'domain', 'optimization', 'webgui', 'nextuid', 'nextgid'] as $tag) {
	verify(section($before, $tag) !== '' && section($before, $tag) === section($after, $tag), "system/{$tag} changed");
}
verify(section($before, 'sha512-hash') === section($after, 'sha512-hash') && str_contains($after, '<keepme flag="x">kept</keepme>'), 'unknown elements survive');
verify(str_contains($after, '<widgets>') && str_contains($after, '<cert>5f0a1b2c3d4e5</cert>') && str_contains($after, '<webguicss>pfSense.css</webguicss>')
	&& str_contains($after, '<dashboardcolumns>2</dashboardcolumns>') && str_contains($after, '<ipsecpsk/>') && str_contains($after, '<customsettings/>'),
	'unknown user children and personal settings survive');
$doc = new DOMDocument();
$doc->loadXML($after);
$xp = new DOMXPath($doc);
verify($xp->evaluate('string(/freesense/system/user[name="ops"]/descr)') === 'Ops Engineer II', 'the edit applied');
verify($xp->evaluate('string(/freesense/system/user[name="ops"]/bcrypt-hash)') === '$2y$12$g1flWm3HB2VxHlhFaWWNme/HoeG1bnG3hXBocpgkcVBwra3jCeAAO', 'untouched hash kept');
verify((new BcryptHasher())->verify('fixture-ops-pass', $xp->evaluate('string(/freesense/system/user[name="ops"]/bcrypt-hash)')), 'old password still works');
verify($xp->evaluate('count(/freesense/system/user)') === 3.0 && $xp->evaluate('string(/freesense/system/user[name="legacy"]/uid)') === '2001', 'other users intact');
$diff = array_diff(explode("\n", canonical($after)), explode("\n", canonical($before)));
verify(count($diff) <= 3, 'an edit changes only the edited user lines: ' . implode(' | ', $diff));
verify(rev($env) === $result['revision'] && $result['message'] === 'Saved user ops.', 'revision returned');

/* ---- create ---- */
$env = environment();
$service = $env['service'];
$admin = holder($env, 'admin');
$input = userInput($env, ['groups' => ['operators'], 'authorizedKeys' => KEY_B . " nina@x\n", 'expires' => '2027-01-31']);
$result = $service->saveUser($admin, $input);
verify($result['message'] === 'Created user nina.' && $result['revision'] === rev($env), 'create result');
$config = ($env['config'])();
$doc = new DOMDocument();
$doc->loadXML($config);
$xp = new DOMXPath($doc);
verify($xp->evaluate('string(/freesense/system/user[name="nina"]/uid)') === '2002' && $xp->evaluate('string(/freesense/system/nextuid)') === '2003', 'uid from nextuid');
verify($xp->evaluate('string(/freesense/system/user[name="nina"]/scope)') === 'user'
	&& $xp->evaluate('string(/freesense/system/user[name="nina"]/expires)') === '01/31/2027', 'scope and expiry');
$hashValue = $xp->evaluate('string(/freesense/system/user[name="nina"]/bcrypt-hash)');
verify($hasher->verify('correct horse', $hashValue) && !str_contains($config, 'correct horse'), 'bcrypt hash stored, no plaintext');
verify($xp->evaluate('count(/freesense/system/group[name="all"]/member[.="2002"])') === 1.0
	&& $xp->evaluate('count(/freesense/system/group[name="operators"]/member[.="2002"])') === 1.0, 'memberships');
verify(base64_decode($xp->evaluate('string(/freesense/system/user[name="nina"]/authorizedkeys)')) === KEY_B . " nina@x\n", 'keys stored in the pinned base64 form');
$os = $env['system'];
verify(isset($os->users['nina']) && $os->users['nina']['uid'] === '2002' && $os->users['nina']['shell'] === '/sbin/nologin'
	&& str_starts_with($os->users['nina']['hash'], '*LOCKED*$2y$04$') && $os->users['nina']['home'] === '/home/nina', 'OS account created locked without a login privilege');
verify($os->groups['2100']['members'] === 'ops,nina' && $os->groups['1998']['name'] === 'all' && str_contains($os->groups['1998']['members'], 'nina'), 'OS groups synced');
verify(file_get_contents($env['root'] . '/os/home/nina/.ssh/authorized_keys') === KEY_B . " nina@x\n", 'authorized_keys written');
verify(!str_contains(implode("\n", $os->log), '$2y$') && !str_contains(implode("\n", $os->log), 'correct horse')
	&& in_array($hashValue, $os->stdin, true), 'the hash goes through stdin only');
verify($service->user($admin, 'nina')['expires'] === '01/31/2027' && $service->user($admin, 'nina')['authorizedKeys'] === 1, 'created user reads back');

/* validation */
$cases = [
	['name', ['name' => 'bad name']], ['name', ['name' => '']], ['name', ['name' => '-dash']], ['name', ['name' => 'ops']], ['name', ['name' => 'root']],
	['name', ['name' => str_repeat('a', 33)]], ['password', ['password' => 'short', 'passwordConfirm' => 'short']], ['password', ['password' => '', 'passwordConfirm' => '']],
	['password', ['password' => 'nina', 'passwordConfirm' => 'nina']], ['passwordConfirm', ['passwordConfirm' => 'different one']],
	['expires', ['expires' => 'tomorrow']], ['expires', ['expires' => '13/40/2030']], ['groups', ['groups' => ['nonexistent']]], ['groups', ['groups' => 'operators']],
	['authorizedKeys', ['authorizedKeys' => 'command="x" ' . KEY_A]], ['disabled', ['disabled' => 'yes']], ['bogus', ['bogus' => 1]], ['revision', ['revision' => 'abc']],
	['fullName', ['fullName' => "tab\there"]], ['fullName', ['fullName' => str_repeat('x', 200)]],
];
foreach ($cases as [$field, $over]) {
	verify(invalidAt(fn() => $service->saveUser($admin, userInput($env, $over + ['name' => 'olga'])), $field), "field {$field} not refused for " . json_encode($over));
}
verify(thrown(fn() => $service->saveUser($admin, userInput($env, ['revision' => str_repeat('0', 64)]))) instanceof DomainException, 'stale revision');
verify(!str_contains(($env['config'])(), 'name>bad name'), 'nothing written for invalid input');

/* rename keeps API keys, moves the home */
$result = $service->saveUser($admin, userInput($env, ['existing' => 'ops', 'name' => 'operator', 'fullName' => 'Ops Engineer', 'password' => '', 'passwordConfirm' => '',
	'groups' => ['operators'], 'authorizedKeys' => KEY_A . " ops@example.test\n"]));
$doc = new DOMDocument();
$doc->loadXML(($env['config'])());
$xp = new DOMXPath($doc);
verify($xp->evaluate('count(/freesense/restapi/apitoken[username="operator"])') === 1.0
	&& $xp->evaluate('count(/freesense/restapi/apitoken[username="ops"])') === 0.0, 'rename keeps the API keys');
verify(!isset($os->users['ops']) && $os->users['operator']['uid'] === '2000' && is_file($env['root'] . '/os/home/operator/.ssh/authorized_keys')
	&& !is_dir($env['root'] . '/os/home/ops'), 'OS rename moved the home');
verify($os->groups['2100']['members'] === 'operator,nina', 'group members follow the rename: ' . $os->groups['2100']['members']);

/* delete: keys removed, memberships removed, OS account and home gone only after the commit */
$apiBefore = $service->user($admin, 'operator')['apiKeys'];
$result = $service->deleteUsers($admin, ['revision' => rev($env), 'names' => ['operator', 'nina']]);
$config = ($env['config'])();
verify($apiBefore === 1 && !str_contains($config, '<username>operator</username>') && str_contains($config, '<username>admin</username>'),
	'delete removes only that user\'s API keys');
verify(!str_contains($config, '<member>2000</member>') && !str_contains($config, '<member>2002</member>') && $result['message'] === 'Deleted 2 users.', 'memberships removed');
verify(!isset($os->users['operator']) && !isset($os->users['nina']) && !is_dir($env['root'] . '/os/home/operator')
	&& !is_dir($env['root'] . '/os/home/nina'), 'OS accounts and homes removed');
$again = $service->saveUser($admin, userInput($env, ['name' => 'operator']));
verify($service->user($admin, 'operator')['apiKeys'] === 0 && $service->users($admin)['users'] !== [], 'a new user of a deleted name has no keys');
$service->deleteUsers($admin, ['revision' => rev($env), 'names' => ['operator']]);

/* ---- disabled, expired, shell by privilege ---- */
$env = environment();
$service = $env['service'];
$admin = holder($env, 'admin');
$os = $env['system'];
$service->saveUser($admin, userInput($env, ['name' => 'dora', 'disabled' => true]));
verify(str_starts_with($os->users['dora']['hash'], '*LOCKED*') && $os->users['dora']['shell'] === '/sbin/nologin', 'disabled is locked');
$service->addPrivileges($admin, ['revision' => rev($env), 'target' => 'user', 'name' => 'dora', 'privileges' => ['user-shell-access', 'page-firewall-rules']]);
verify($os->users['dora']['shell'] === '/sbin/nologin' && str_starts_with($os->users['dora']['hash'], '*LOCKED*'), 'a disabled user stays locked after a privilege change');
$service->saveUser($admin, userInput($env, ['existing' => 'dora', 'name' => 'dora', 'disabled' => false, 'password' => '', 'passwordConfirm' => '']));
verify($os->users['dora']['shell'] === '/bin/tcsh' && !str_starts_with($os->users['dora']['hash'], '*LOCKED*'), 'enabled with shell access');
$service->saveUser($admin, userInput($env, ['existing' => 'dora', 'name' => 'dora', 'expires' => '01/01/2020', 'password' => '', 'passwordConfirm' => '']));
verify($os->users['dora']['shell'] === '/sbin/nologin' && str_starts_with($os->users['dora']['hash'], '*LOCKED*'), 'expired is locked');
$service->saveUser($admin, userInput($env, ['existing' => 'dora', 'name' => 'dora', 'expires' => '', 'password' => '', 'passwordConfirm' => '']));
$service->removePrivilege($admin, ['revision' => rev($env), 'target' => 'user', 'name' => 'dora', 'privilege' => 'user-shell-access']);
verify($os->users['dora']['shell'] === '/sbin/nologin' && str_starts_with($os->users['dora']['hash'], '*LOCKED*'), 'no login privilege locks the account');
// group privilege changes reach the member accounts
$service->saveGroup($admin, ['revision' => rev($env), 'existing' => '', 'name' => 'shellers', 'description' => 'Shell', 'scope' => 'local', 'members' => ['dora']]);
verify($os->groups['2101']['name'] === 'shellers' && $os->groups['2101']['members'] === 'dora', 'new group gets nextgid and is synced');
$service->addPrivileges($admin, ['revision' => rev($env), 'target' => 'group', 'name' => 'shellers', 'privileges' => ['user-shell-access']]);
verify($os->users['dora']['shell'] === '/bin/tcsh', 'a group privilege reaches its members');
$service->saveGroup($admin, ['revision' => rev($env), 'existing' => 'shellers', 'name' => 'shells2', 'description' => 'Shell', 'scope' => 'local', 'members' => []]);
verify($os->groups['2101']['name'] === 'shells2' && $os->groups['2101']['members'] === '' && $os->users['dora']['shell'] === '/sbin/nologin', 'group rename and member removal');
$service->deleteGroups($admin, ['revision' => rev($env), 'names' => ['shells2']]);
verify(!isset($os->groups['2101']) && $service->group($admin, 'admins')['name'] === 'admins', 'group deleted');
verify(thrown(fn() => $service->group($admin, 'shells2')) instanceof OutOfBoundsException, 'deleted group is gone');
verify(invalidAt(fn() => $service->saveGroup($admin, ['revision' => rev($env), 'existing' => '', 'name' => 'x y', 'description' => '',
	'scope' => 'local', 'members' => []]), 'name'), 'group name rule');
verify(invalidAt(fn() => $service->saveGroup($admin, ['revision' => rev($env), 'existing' => '', 'name' => 'operators', 'description' => '',
	'scope' => 'local', 'members' => []]), 'name'), 'group name unique');
verify(invalidAt(fn() => $service->saveGroup($admin, ['revision' => rev($env), 'existing' => '', 'name' => 'g1', 'description' => '',
	'scope' => 'local', 'members' => ['ghost']]), 'members'), 'unknown member');
verify(invalidAt(fn() => $service->saveGroup($admin, ['revision' => rev($env), 'existing' => '', 'name' => 'g1', 'description' => '',
	'scope' => 'system', 'members' => []]), 'scope'), 'system groups cannot be created');
$service->saveGroup($admin, ['revision' => rev($env), 'existing' => '', 'name' => 'Remote Admins', 'description' => '', 'scope' => 'remote', 'members' => []]);
verify(!isset($os->groups['2102']) && $service->group($admin, 'Remote Admins')['scope'] === 'remote', 'a remote group has no OS group');

/* ---- guard rules through the service ---- */
$opsHolder = holder($env, 'ops');
verify($opsHolder !== null, 'ops holder');
verify(refusedWith(fn() => $service->addPrivileges($opsHolder,
	['revision' => rev($env), 'target' => 'user', 'name' => 'dora', 'privileges' => ['page-all']]), 403), 'no escalation to page-all');
verify(refusedWith(fn() => $service->saveUser($opsHolder, userInput($env,
	['existing' => 'admin', 'name' => 'admin', 'password' => '', 'passwordConfirm' => '', 'groups' => ['admins']])), 403),
	'cannot manage a more privileged user');
verify(refusedWith(fn() => $service->saveUser($opsHolder, userInput($env, ['name' => 'esc', 'groups' => ['admins']])), 403), 'cannot add a user to a more privileged group');
verify(refusedWith(fn() => $service->deleteUsers($admin, ['revision' => rev($env), 'names' => ['admin']]), 409), 'system user not deletable');
verify(refusedWith(fn() => $service->saveUser($admin, userInput($env,
	['existing' => 'admin', 'name' => 'root2', 'password' => '', 'passwordConfirm' => '', 'groups' => ['admins']])), 409),
	'system user not renamable');
verify(refusedWith(fn() => $service->saveUser($admin, userInput($env,
	['existing' => 'admin', 'name' => 'admin', 'password' => '', 'passwordConfirm' => '', 'groups' => []])), 409), 'last admin stays in admins');
verify(refusedWith(fn() => $service->saveUser($admin, userInput($env,
	['existing' => 'admin', 'name' => 'admin', 'disabled' => true, 'password' => '', 'passwordConfirm' => '', 'groups' => ['admins']])), 409),
	'system user not disableable');
verify(refusedWith(fn() => $service->deleteGroups($admin, ['revision' => rev($env), 'names' => ['admins']]), 409), 'system group not deletable');
verify(refusedWith(fn() => $service->saveGroup($admin, ['revision' => rev($env), 'existing' => 'admins', 'name' => 'admins', 'description' => 'x',
	'scope' => 'local', 'members' => []]), 409), 'last admin group member');
verify(refusedWith(fn() => $service->removePrivilege($admin,
	['revision' => rev($env), 'target' => 'group', 'name' => 'admins', 'privilege' => 'page-all']), 409), 'page-all stays on admins');
verify(refusedWith(fn() => $service->deleteUsers($opsHolder, ['revision' => rev($env), 'names' => ['ops']]), 409), 'cannot delete yourself');
verify(invalidAt(fn() => $service->addPrivileges($admin, ['revision' => rev($env), 'target' => 'user', 'name' => 'dora',
	'privileges' => ['page-made-up']]), 'privileges'), 'unknown privilege not assignable');
verify(invalidAt(fn() => $service->removePrivilege($admin, ['revision' => rev($env), 'target' => 'user', 'name' => 'dora',
	'privilege' => 'page-all']), 'privilege'), 'only direct privileges removable');
verify(refusedWith(fn() => $service->deleteUsers($admin, ['revision' => rev($env), 'names' => ['nobody']]), 409), 'unknown user delete');
// page grants and read-only
$plain = new PrivilegeHolder('plain', '9', ['page-dashboard-all']);
verify(refusedWith(fn() => $service->users($plain), 403) && refusedWith(fn() => $service->groups($plain), 403)
	&& refusedWith(fn() => $service->privileges($plain), 403), 'reads need a grant');
verify(refusedWith(fn() => $service->saveUser($plain, userInput($env)), 403)
	&& refusedWith(fn() => $service->changeOwnPassword($plain, ['current' => 'a', 'new' => 'b', 'confirm' => 'b']), 403), 'writes need a grant');
$reader = new PrivilegeHolder('reader', '9', ['page-system-usermanager', 'page-system-groupmanager', 'user-config-readonly']);
verify(count($service->users($reader)['users']) > 0 && array_unique(array_column($service->users($reader)['users'], 'canEdit')) === [false],
	'read-only user sees disabled controls');
verify(refusedWith(fn() => $service->saveUser($reader, userInput($env)), 403)
	&& refusedWith(fn() => $service->deleteGroups($reader, ['revision' => rev($env), 'names' => ['operators']]), 403), 'read-only user cannot write');
$readOnlyAdmin = new PrivilegeHolder('admin', '0', ['page-all', 'user-config-readonly']);
verify(refusedWith(fn() => $service->saveUser($readOnlyAdmin, userInput($env)), 403), 'read-only applies to a superuser too');
$userManager = new PrivilegeHolder('mgr', '9', ['page-system-usermanager', 'page-dashboard-all']);
verify(count($service->users($userManager)['users']) > 0 && refusedWith(fn() => $service->groups($userManager), 403)
	&& refusedWith(fn() => $service->addPrivileges($userManager,
	['revision' => rev($env), 'target' => 'user', 'name' => 'dora', 'privileges' => ['page-dashboard-all']]), 403), 'grants are per page');
verify(invalidAt(fn() => $service->addPrivileges($admin, ['revision' => rev($env), 'target' => 'host', 'name' => 'dora', 'privileges' => ['page-all']]), 'target'), 'target rule');

/* ---- rollback of configuration AND OS ---- */
$env = environment();
$service = $env['service'];
$admin = holder($env, 'admin');
$os = $env['system'];
$configBefore = ($env['config'])();
$stateBefore = $os->state();
$keysBefore = file_get_contents($env['root'] . '/os/home/ops/.ssh/authorized_keys');
$os->failOn = 'groupmod -g 2100';
$error = thrown(fn() => $service->saveUser($admin, userInput($env, ['existing' => 'ops', 'name' => 'ops2', 'password' => 'new password 1', 'passwordConfirm' => 'new password 1',
	'groups' => ['operators'], 'authorizedKeys' => KEY_B . "\n"])));
$os->failOn = null;
verify($error instanceof RuntimeException && str_contains($error->getMessage(), 'previous accounts were restored'), 'failed apply reports the restore');
verify(($env['config'])() === $configBefore, 'failed apply leaves the committed configuration untouched');
verify($os->state() === $stateBefore && file_get_contents($env['root'] . '/os/home/ops/.ssh/authorized_keys') === $keysBefore
	&& is_dir($env['root'] . '/os/home/ops'), 'failed apply restores the OS accounts, home and keys');
// failure when creating: the new account must disappear again, home included
$os->failOn = 'groupadd -n all';
$stateBefore = $os->state();
$error = thrown(fn() => $service->saveUser($admin, userInput($env, ['name' => 'tess'])));
$os->failOn = null;
verify($error instanceof RuntimeException && !isset($os->users['tess']) && !is_dir($env['root'] . '/os/home/tess') && $os->state() === $stateBefore
	&& ($env['config'])() === $configBefore, 'a failed create leaves nothing behind');
// failure of the account command itself
$os->failOn = 'useradd';
$error = thrown(fn() => $service->saveUser($admin, userInput($env, ['name' => 'tess'])));
$os->failOn = null;
verify($error instanceof RuntimeException && $os->state() === $stateBefore && ($env['config'])() === $configBefore, 'a failed useradd changes nothing');
// failure on delete restores the account with its hash
$os->failOn = 'groupmod -g 2100';
$error = thrown(fn() => $service->deleteUsers($admin, ['revision' => rev($env), 'names' => ['ops']]));
$os->failOn = null;
verify($error instanceof RuntimeException && isset($os->users['ops']) && $os->users['ops']['hash'] === $stateBefore['users']['ops']['hash'] && is_dir($env['root'] . '/os/home/ops')
	&& ($env['config'])() === $configBefore, 'a failed delete restores the account and keeps the home');
// the commit fails after the OS changed: the OS is put back
mkdir($env['root'] . '/cfg/config-history.json');
$error = thrown(fn() => $service->saveUser($admin, userInput($env, ['name' => 'tess'])));
rmdir($env['root'] . '/cfg/config-history.json');
verify($error !== null && !isset($os->users['tess']) && !is_dir($env['root'] . '/os/home/tess') && $os->state() === $stateBefore
	&& ($env['config'])() === $configBefore, 'a failed commit restores the OS');
$error = thrown(function () use ($service, $admin, $env) {
	mkdir($env['root'] . '/cfg/config-history.json');
	try {
		$service->deleteUsers($admin, ['revision' => rev($env), 'names' => ['legacy']]);
	} finally {
		rmdir($env['root'] . '/cfg/config-history.json');
	}
});
verify($error !== null && ($env['config'])() === $configBefore && isset($os->users['ops']), 'a failed commit after a delete keeps the configuration');

/* ---- own password ---- */
$env = environment();
$service = $env['service'];
$admin = holder($env, 'admin');
$os = $env['system'];
$opsHolder = new PrivilegeHolder('ops', '2000', ['page-system-usermanager-passwordmg']);
$ownHash = static function () use ($env): string {
	$doc = new DOMDocument();
	$doc->loadXML(($env['config'])());
	return (new DOMXPath($doc))->evaluate('string(/freesense/system/user[name="ops"]/bcrypt-hash)');
};
$oldHash = $ownHash();
verify(invalidAt(fn() => $service->changeOwnPassword($opsHolder,
	['current' => 'wrong password', 'new' => 'a brand new one', 'confirm' => 'a brand new one']), 'current'), 'current password required');
verify(invalidAt(fn() => $service->changeOwnPassword($opsHolder,
	['current' => 'fixture-ops-pass', 'new' => 'a brand new one', 'confirm' => 'another one']), 'confirm'), 'confirmation');
verify(invalidAt(fn() => $service->changeOwnPassword($opsHolder, ['current' => 'fixture-ops-pass', 'new' => 'ops', 'confirm' => 'ops']), 'new'), 'policy');
verify($ownHash() === $oldHash, 'nothing changed by refused attempts');
$sessionBefore = $service->user($admin, 'ops');
$result = $service->changeOwnPassword($opsHolder, ['current' => 'fixture-ops-pass', 'new' => 'a brand new one', 'confirm' => 'a brand new one']);
verify((new BcryptHasher())->verify('a brand new one', $ownHash()) && !(new BcryptHasher())->verify('fixture-ops-pass', $ownHash()), 'password changed');
verify(str_contains($os->users['ops']['hash'], '$2y$04$') && $service->user($admin, 'ops')['apiKeys'] === 1,
	'OS password follows; API keys stay (as pinned local_user_set_password)');
verify(str_contains(($env['config'])(), '<session_generation>'), 'sessions are revoked through session_generation');
$legacyHolder = new PrivilegeHolder('legacy', '2001', ['page-system-usermanager-passwordmg']);
$service->changeOwnPassword($legacyHolder, ['current' => 'legacy-pass', 'new' => 'legacy upgraded', 'confirm' => 'legacy upgraded']);
$config = ($env['config'])();
verify(!str_contains($config, '<sha512-hash>') && str_contains($config, '<disabled/>') && $service->user($admin, 'legacy')['disabled'],
	'a legacy hash is replaced by bcrypt, nothing else changes');
verify(refusedWith(fn() => $service->changeOwnPassword(new PrivilegeHolder('ghost', '9', ['page-system-usermanager-passwordmg']),
	['current' => 'a', 'new' => 'long enough 1', 'confirm' => 'long enough 1']), 409), 'non-local account');

/* ---- the admin account (uid 0): root password and sshd ---- */
$env = environment();
$service = $env['service'];
$admin = holder($env, 'admin');
$os = $env['system'];
$os->users['root'] = ['name' => 'root', 'hash' => '*', 'uid' => '0', 'gid' => '0', 'comment' => 'Charlie', 'home' => '/root', 'shell' => '/bin/csh'];
$service->saveUser($admin, userInput($env, ['existing' => 'admin', 'name' => 'admin', 'fullName' => 'Boss', 'password' => 'new admin pass',
	'passwordConfirm' => 'new admin pass', 'groups' => ['admins']]));
verify(str_contains($os->users['root']['hash'], '$2y$04$') && $os->users['root']['shell'] === '/bin/sh' && $os->users['admin']['shell'] === '/etc/rc.initial'
	&& $os->users['admin']['home'] === '/root' && !str_contains($os->users['admin']['hash'], 'LOCKED'), 'uid 0 sets root and keeps the console menu');
verify(in_array('/usr/sbin/service sshd restart', $os->log, true), 'sshd restarts after an administrator change');
verify(count(array_filter($os->log, static fn(string $l): bool => str_contains($l, 'useradd') && str_contains($l, '-o'))) === 1, 'duplicate uid only for uid 0');

/* ---- package N: IPsec pre-shared key, command history, user certificates ---- */
$env = environment();
$service = $env['service'];
$admin = holder($env, 'admin');
$os = $env['system'];
$xml = static function () use ($env): DOMXPath {
	$d = new DOMDocument();
	$d->loadXML(($env['config'])());
	return new DOMXPath($d);
};
// A pre-existing shell start file survives the history switch both ways.
mkdir($env['root'] . '/os/home/nell', 0700, true);
file_put_contents($env['root'] . '/os/home/nell/.tcshrc', 'alias ll ls -l');
$service->saveUser($admin, userInput($env, ['name' => 'nell', 'ipsecpsk' => 'psk-for-nell', 'keephistory' => true]));
$rc = file_get_contents($env['root'] . '/os/home/nell/.tcshrc');
verify(str_starts_with($rc, "alias ll ls -l\n# BEGIN FreeSense command history\nif ( \$?prompt ) then\n")
	&& str_contains($rc, 'set savehist = (1000 merge)') && str_ends_with($rc, "# END FreeSense command history\n"),
	'history block added after the existing content');
verify($xml()->evaluate('count(/freesense/system/user[name="nell"]/keephistory)') === 1.0
	&& $xml()->evaluate('string(/freesense/system/user[name="nell"]/ipsecpsk)') === 'psk-for-nell',
	'keephistory and ipsecpsk stored as pinned elements');
$detail = $service->user($admin, 'nell');
verify($detail['keepHistory'] === true && $detail['ipsecPskSet'] === true && !str_contains(json_encode($detail), 'psk-for-nell'), 'the pre-shared key is never read back');
$again = userInput($env, ['existing' => 'nell', 'name' => 'nell', 'password' => '', 'passwordConfirm' => '', 'keephistory' => true]);
$before = file_get_contents($env['root'] . '/os/home/nell/.tcshrc');
$service->saveUser($admin, $again);
verify(file_get_contents($env['root'] . '/os/home/nell/.tcshrc') === $before
	&& $xml()->evaluate('string(/freesense/system/user[name="nell"]/ipsecpsk)') === 'psk-for-nell',
	'an empty key field and an unchanged flag change nothing');
$service->saveUser($admin, userInput($env, ['existing' => 'nell', 'name' => 'nell', 'password' => '', 'passwordConfirm' => '', 'keephistory' => false, 'clearIpsecPsk' => true]));
verify(file_get_contents($env['root'] . '/os/home/nell/.tcshrc') === "alias ll ls -l\n" && $xml()->evaluate('count(/freesense/system/user[name="nell"]/keephistory)') === 0.0
	&& $xml()->evaluate('count(/freesense/system/user[name="nell"]/ipsecpsk)') === 0.0, 'switching off removes only the block; the key is removed on request');
$service->saveUser($admin, userInput($env, ['name' => 'olga', 'keephistory' => true]));
verify(is_file($env['root'] . '/os/home/olga/.tcshrc'), 'a new user gets the block');
$service->saveUser($admin, userInput($env, ['existing' => 'olga', 'name' => 'olga', 'password' => '', 'passwordConfirm' => '', 'keephistory' => false]));
verify(!file_exists($env['root'] . '/os/home/olga/.tcshrc'), 'a file with nothing but the block is removed');
verify(invalidAt(fn() => $service->saveUser($admin, userInput($env, ['name' => 'pia', 'ipsecpsk' => "bad\xc3\xa9key"])), 'ipsecpsk'), 'a non-ASCII pre-shared key is refused');
verify(invalidAt(fn() => $service->saveUser($admin, userInput($env, ['name' => 'pia', 'keephistory' => 'yes'])), 'keephistory'), 'the history flag must be a Boolean');

// User certificates: an internal authority signs; the Certificates package class owns the work.
$ssl = new OpenSslOperations();
[$caCert, $caKey] = $ssl->issue(new Subject('Test CA', 'DE', '', 'Berlin', 'Example Org'), new KeySpec('ECDSA', 2048, 'prime256v1', 'sha256'), 3650, 'ca', []);
$env['store']->editDocument(function (DOMDocument $d) use ($caCert, $caKey): array {
	(new PkiSection($d, 'ca'))->save(['refid' => 'aaaaaaaaaaaaa', 'descr' => 'Test CA', 'crt' => PkiSection::encode($caCert), 'prv' => PkiSection::encode($caKey), 'serial' => '1']);
	return [];
});
$request = ['createCert' => true, 'certName' => 'carl cert', 'certCaref' => 'aaaaaaaaaaaaa', 'certKeytype' => 'ECDSA', 'certEcname' => 'prime256v1',
	'certDigest' => 'sha256', 'certLifetime' => 365];
$service->saveUser($admin, userInput($env, ['name' => 'carl'] + $request));
$refid = $xml()->evaluate('string(/freesense/system/user[name="carl"]/cert)');
verify(preg_match('/\A[a-f0-9]{13}\z/', $refid) === 1 && $xml()->evaluate('count(/freesense/cert[refid="' . $refid . '"])') === 1.0
	&& $xml()->evaluate('string(/freesense/cert[refid="' . $refid . '"]/caref)') === 'aaaaaaaaaaaaa'
		&& $xml()->evaluate('string(/freesense/cert[refid="' . $refid . '"]/descr)') === 'carl cert',
		'the user certificate is a cert section linked from the user');
$info = FreeSense\System\Certificates\X509Info::fromPem(PkiSection::pem((new PkiSection($env['store']->document(), 'cert'))->find($refid), 'crt'));
verify($info->commonName === 'carl' && str_contains($info->subject, 'O=Example Org') && str_contains($info->subject, 'L=Berlin')
	&& !$info->selfSigned, 'common name is the user, the subject follows the authority');
$detail = $service->user($admin, 'carl');
verify(count($detail['certificates']) === 1 && $detail['certificates'][0]['descr'] === 'carl cert' && $detail['certificates'][0]['ca'] === 'Test CA'
	&& $detail['certificateAuthorities'] === [['refid' => 'aaaaaaaaaaaaa', 'descr' => 'Test CA']], 'detail lists the certificate and the signing authorities');
verify(!str_contains(json_encode($detail), 'PRIVATE KEY'), 'no key material in the user read');
// Refusals leave nothing behind.
$was = rev($env);
foreach ([['certCaref', 'bbbbbbbbbbbbb'], ['certLifetime', 4000], ['certKeytype', 'DSA'], ['certName', '']] as [$field, $value]) {
	verify(invalidAt(fn() => $service->saveUser($admin, userInput($env, ['name' => 'dan', $field => $value] + $request)), $field), "certificate field $field is checked");
}
verify(rev($env) === $was && $xml()->evaluate('count(/freesense/system/user[name="dan"])') === 0.0, 'a refused certificate creates no user');
// Add to an existing user, then drop the association (the certificate stays).
$result = $service->addUserCertificate($admin, ['revision' => rev($env), 'user' => 'carl', 'certName' => 'second', 'certCaref' => 'aaaaaaaaaaaaa', 'certLifetime' => 30]);
verify(str_contains($result['message'], 'second') && count($service->user($admin, 'carl')['certificates']) === 2, 'a certificate is added to an existing user');
verify(thrown(fn() => $service->addUserCertificate($admin, ['revision' => str_repeat('0', 64), 'user' => 'carl', 'certName' => 'x',
	'certCaref' => 'aaaaaaaaaaaaa'])) instanceof DomainException, 'a stale revision is refused');
verify(thrown(fn() => $service->addUserCertificate($admin, ['revision' => rev($env), 'user' => 'ghost', 'certName' => 'x',
	'certCaref' => 'aaaaaaaaaaaaa'])) instanceof OutOfBoundsException, 'unknown user');
verify(refusedWith(fn() => $service->addUserCertificate(new PrivilegeHolder('ops', '2000', ['page-system-usermanager', 'user-config-readonly']),
	['revision' => rev($env), 'user' => 'carl', 'certName' => 'x', 'certCaref' => 'aaaaaaaaaaaaa']), 403),
	'the read-only privilege blocks certificate creation');
verify(invalidAt(fn() => $service->removeUserCertificate($admin, ['revision' => rev($env), 'user' => 'carl', 'refid' => 'ccccccccccccc']), 'refid'),
	'an unknown association is refused');
$service->removeUserCertificate($admin, ['revision' => rev($env), 'user' => 'carl', 'refid' => $refid]);
verify(count($service->user($admin, 'carl')['certificates']) === 1 && $xml()->evaluate('count(/freesense/cert[refid="' . $refid . '"])') === 1.0,
	'removing the association keeps the certificate');

// A change made by another owner (the high availability receive) runs in the account transaction: the OS accounts follow it.
$hand = environment();
verify(isset($hand['system']->users['ops']), 'the fixture has the ops account');
$outcome = $hand['service']->applyDocumentChange(static function (DOMDocument $d): array {
	foreach (iterator_to_array((new DOMXPath($d))->query('/freesense/system/user[name="ops"]')) as $user) {
		$user->parentNode->removeChild($user);
	}
	return ['synchronizeusers'];
});
verify($outcome === ['synchronizeusers'] && !isset($hand['system']->users['ops']) && !str_contains(($hand['config'])(), '<name>ops</name>'),
	'a received user list removes the OS account of a user that disappeared and is saved');
$before = ($hand['config'])();
verify(thrown(fn() => $hand['service']->applyDocumentChange(static function (DOMDocument $d): array {
	throw new InvalidArgumentException('refused payload');
})) instanceof InvalidArgumentException && ($hand['config'])() === $before, 'a refused change saves nothing');

/* ---- two-factor: group membership stays within reach, state goes with the account ---- */
$env = environment();
$env['store']->editDocument(static function (DOMDocument $doc): void { (new FreeSense\Auth\TwoFactor\TwoFactorAccounts($doc))->mark('group', 'operators', true); });
// Everything the group grants is within reach; its would-be member is not.
$delegate = new PrivilegeHolder('ops', '2000', ['page-system-groupmanager', ...holder($env, 'ops')->privileges]);
$members = ['revision' => $env['service']->groups(holder($env, 'admin'))['revision'], 'existing' => 'operators', 'name' => 'operators', 'scope' => 'local',
	'description' => '', 'members' => ['ops', 'admin']];
verify(thrown(fn() => $env['service']->saveGroup($delegate, $members)) instanceof AccountRefused, 'A delegate cannot pull an administrator into a group that requires two-factor.');
$state = new FreeSense\Auth\TwoFactor\TwoFactorState($env['store']->directory);
$env['service']->saveUser(holder($env, 'admin'), userInput($env));
$state->hold('nina', 'GEZDGNBVGY3TQOJQ', 1_800_000_000);
$env['service']->deleteUsers(holder($env, 'admin'), ['revision' => rev($env), 'names' => ['nina']]);
verify($state->pending('nina', 1_800_000_001) === null, 'A deleted account leaves no two-factor state to a later one of the same name.');

echo "AccountServiceTest: {$checks} checks passed\n";
