<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\Accounts\AccountOperations;
use FreeSense\Auth\Accounts\AccountRefused;
use FreeSense\Auth\Accounts\PrivilegeHolder;
use FreeSense\Auth\Accounts\Refusal;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Accounts\AccountsForm;
use FreeSense\Http\Accounts\AccountsView;
use FreeSense\Http\FormConditions;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\ManagementRouter;
use FreeSense\Http\ScalarInput;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function checkAccounts(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

/** A stand-in for AccountService: reads come from a pinned-format fixture, writes are recorded, failures are scripted. */
final class FakeAccounts implements AccountOperations {
	public const string REVISION = 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc';
	public array $calls = [];
	public ?Throwable $failure = null;
	public array $users = [];
	public array $groups = [];

	public function __construct(string $fixture) {
		$document = new DOMDocument();
		$document->load($fixture);
		$xml = new DOMXPath($document);
		$names = [];
		foreach ($xml->query('/freesense/system/user') as $user) {
			$names[$xml->evaluate('string(uid)', $user)] = $xml->evaluate('string(name)', $user);
		}
		foreach ($xml->query('/freesense/system/group') as $group) {
			$members = [];
			foreach ($xml->query('member', $group) as $member) {
				$members[] = $names[$member->textContent] ?? '?';
			}
			$this->groups[] = ['name' => $xml->evaluate('string(name)', $group), 'description' => $xml->evaluate('string(description)', $group),
				'scope' => $xml->evaluate('string(scope)', $group), 'gid' => $xml->evaluate('string(gid)', $group), 'members' => $members,
				'privilegeCount' => (int)$xml->evaluate('count(priv)', $group), 'canEdit' => true, 'canDelete' => $xml->evaluate('string(scope)', $group) !== 'system',
				'bcrypt-hash' => 'must be scrubbed'];
		}
		foreach ($xml->query('/freesense/system/user') as $user) {
			$name = $xml->evaluate('string(name)', $user);
			$groups = array_values(array_map(static fn(array $g): string => $g['name'], array_filter($this->groups, static fn(array $g): bool => in_array($name, $g['members'], true))));
			$this->users[] = ['name' => $name, 'fullName' => $xml->evaluate('string(descr)', $user), 'scope' => $xml->evaluate('string(scope)', $user),
				'disabled' => $xml->evaluate('boolean(disabled)', $user), 'expires' => $xml->evaluate('string(expires)', $user), 'groups' => $groups,
				'privilegeCount' => (int)$xml->evaluate('count(priv)', $user), 'apiKeys' => 0, 'canEdit' => true, 'canDelete' => $xml->evaluate('string(scope)', $user) === 'user',
				'hash' => 'must be scrubbed'];
		}
	}

	private function guard(string $name, array $arguments = []): void {
		$this->calls[] = [$name, ...$arguments];
		if ($this->failure !== null) {
			throw $this->failure;
		}
	}

	public function users(PrivilegeHolder $caller): array {
		$this->guard('users', [$caller]);
		return ['revision' => self::REVISION, 'users' => $this->users, 'shellPrograms' => []];
	}

	public function user(PrivilegeHolder $caller, string $name): array {
		$this->guard('user', [$caller, $name]);
		foreach ($this->users as $user) {
			if ($user['name'] === $name) {
				return $user + ['revision' => self::REVISION, 'privileges' => [], 'password' => 'must be scrubbed'];
			}
		}
		throw new OutOfBoundsException("private: no user $name");
	}

	public function groups(PrivilegeHolder $caller): array {
		$this->guard('groups', [$caller]);
		return ['revision' => self::REVISION, 'groups' => $this->groups];
	}

	public function group(PrivilegeHolder $caller, string $name): array {
		$this->guard('group', [$caller, $name]);
		foreach ($this->groups as $group) {
			if ($group['name'] === $name) {
				return $group + ['revision' => self::REVISION, 'privileges' => []];
			}
		}
		throw new OutOfBoundsException("private: no group $name");
	}

	public function privileges(PrivilegeHolder $caller): array {
		$this->guard('privileges', [$caller]);
		return [['id' => 'page-status-services', 'label' => 'Status > Services', 'description' => 'Services', 'held' => true]];
	}

	private function write(string $name, PrivilegeHolder $caller, array $input): array {
		$this->guard($name, [$caller, $input]);
		return ['message' => 'Saved.', 'revision' => str_repeat('d', 64), 'passwordHash' => 'must not leak'];
	}

	public function saveUser(PrivilegeHolder $caller, array $input): array { return $this->write('saveUser', $caller, $input); }
	public function deleteUsers(PrivilegeHolder $caller, array $input): array { return $this->write('deleteUsers', $caller, $input); }
	public function addUserCertificate(PrivilegeHolder $caller, array $input): array { return $this->write('addUserCertificate', $caller, $input); }
	public function removeUserCertificate(PrivilegeHolder $caller, array $input): array { return $this->write('removeUserCertificate', $caller, $input); }
	public function saveGroup(PrivilegeHolder $caller, array $input): array { return $this->write('saveGroup', $caller, $input); }
	public function deleteGroups(PrivilegeHolder $caller, array $input): array { return $this->write('deleteGroups', $caller, $input); }
	public function addPrivileges(PrivilegeHolder $caller, array $input): array { return $this->write('addPrivileges', $caller, $input); }
	public function removePrivilege(PrivilegeHolder $caller, array $input): array { return $this->write('removePrivilege', $caller, $input); }
	public function changeOwnPassword(PrivilegeHolder $caller, array $input): array { return $this->write('changeOwnPassword', $caller, $input); }
}

$rev = FakeAccounts::REVISION;
$grants = ['users' => 'page-system-usermanager', 'groups' => 'page-system-groupmanager', 'privs' => 'page-system-usermanager-addprivs',
	'password' => 'page-system-usermanager-passwordmg'];

// 1. Each page grant covers its own reads and writes; scope and read-only flags still apply; no grant opens another page.
foreach ([[ApiPermission::UserManager, ApiPermission::EditUserManager, $grants['users'], 'system.usermanager'],
	[ApiPermission::GroupManager, ApiPermission::EditGroupManager, $grants['groups'], 'system.groupmanager'],
	[ApiPermission::UserPrivileges, ApiPermission::EditUserPrivileges, $grants['privs'], 'system.usermanager-addprivs'],
	[ApiPermission::OwnPasswordPage, ApiPermission::ChangeOwnPassword, $grants['password'], 'system.passwordmg']] as [$read, $write, $grant, $area]) {
	checkAccounts($read->permits([$grant], []) && $write->permits([$grant], []) && $read->permits([$grant], ["$area:read"]) && !$write->permits([$grant], ["$area:read"])
		&& $write->permits([$grant], ["$area:write"]), "The $grant grant must govern reads and writes.");
	checkAccounts(!$write->permits([$grant], [], true) && !$write->permits([$grant, 'user-config-readonly'], []) && $read->permits([$grant, 'user-config-readonly'], []),
		"A read-only caller must read but not write $area.");
	foreach (array_diff($grants, [$grant]) as $other) {
		checkAccounts(!$read->permits([$other], []) && !$write->permits([$other], []), "Grant $other opened $area.");
	}
	checkAccounts(!$read->permits([$grant], ['users:write']) && !$read->permits([$grant], ['interfaces.nicsettings:write']), "A key scoped to another area reached $area.");
	checkAccounts($read->scopeArea() === $area && $write->value === "$area:write", "The scope area of $area changed.");
}

// 2. Routes: pages open the shell, reads are explicit, a detail read names exactly one account.
foreach (AccountsView::PAGES as $path) {
	checkAccounts(ManagementRoute::resolve($path) === ManagementRoute::Shell, "Page $path must open the shell.");
}
checkAccounts(ManagementRoute::resolve(AccountsView::USERS) === ManagementRoute::AccountUsers && ManagementRoute::resolve(AccountsView::USER) === ManagementRoute::AccountUser
	&& ManagementRoute::resolve(AccountsView::GROUPS) === ManagementRoute::AccountGroups && ManagementRoute::resolve(AccountsView::GROUP) === ManagementRoute::AccountGroup
	&& ManagementRoute::resolve(AccountsView::PRIVILEGES) === ManagementRoute::AccountPrivileges, 'A User Manager read is unregistered.');
foreach ([AccountsForm::PAGE . '/other', AccountsView::USERS . '/x', AccountsView::USER . '/admin', AccountsForm::PAGE . '/users', AccountsView::PRIVILEGES . '/add'] as $path) {
	checkAccounts(ManagementRoute::resolve($path) === null, "An unregistered User Manager path resolved: $path");
}
foreach ([[ManagementRoute::AccountUsers, ApiPermission::UserManager], [ManagementRoute::AccountUser, ApiPermission::UserManager],
	[ManagementRoute::AccountGroups, ApiPermission::GroupManager],
	[ManagementRoute::AccountGroup, ApiPermission::GroupManager], [ManagementRoute::AccountPrivileges, ApiPermission::UserPrivileges]] as [$route, $permission]) {
	checkAccounts($route->permission() === $permission && $route->method() === 'GET' && $route->publicFile() === null, "Route {$route->name} has the wrong grant or method.");
}
foreach ([ManagementRoute::AccountUsers, ManagementRoute::AccountGroups, ManagementRoute::AccountPrivileges] as $route) {
	checkAccounts($route->query('') === [], 'A list read must not take a query.');
	try {
		$route->query('name=x');
		throw new RuntimeException('A list read accepted a query field.');
	} catch (InvalidArgumentException) {
	}
}
foreach ([ManagementRoute::AccountUser, ManagementRoute::AccountGroup] as $route) {
	checkAccounts($route->query('name=Remote%20Ops') === ['name' => 'Remote Ops'] && $route->query('name=alice') === ['name' => 'alice'], 'A detail read must decode one name.');
	foreach (['', 'name=', 'name=a&name=b', 'name=a&x=b', 'x=a', 'name=' . str_repeat('a', 65), 'name=a%3Cb', 'name[]=a'] as $bad) {
		try {
			$route->query($bad);
			throw new RuntimeException("A detail read accepted $bad.");
		} catch (InvalidArgumentException) {
		}
	}
}
checkAccounts(ManagementRoute::resolve('/assets/system/user-manager.js') === ManagementRoute::AccountsScript
	&& ManagementRoute::AccountsScript->publicFile() === ['www/assets/system/user-manager.js', 'text/javascript']
	&& ManagementRoute::resolve('/assets/system/user-manager.css') === ManagementRoute::AccountsStyles
	&& ManagementRoute::AccountsStyles->publicFile() === ['www/assets/system/user-manager.css', 'text/css']
	&& ManagementRoute::AccountsScript->permission() === null && ManagementRoute::AccountsStyles->permission() === null, 'The page assets must be explicit public files.');
$prefix = dirname(__DIR__) . '/src/usr/local';
foreach (['www/assets/system/user-manager.js', 'www/assets/system/user-manager.css'] as $file) {
	checkAccounts(is_file("$prefix/$file"), "Missing shipped asset $file.");
}

// 3. Registered commands: paths, one write grant each, bounded requests, valid descriptors.
$commands = ManagementRouter::systemCommands();
$paths = [];
$byCommand = [AccountsForm::FleetConsent->value => ['revision', 'enabled'],
	AccountsForm::SaveUser->value => ['revision', 'existing', 'name', 'fullName', 'password', 'passwordConfirm', 'expires', 'disabled', 'groups', 'authorizedKeys',
		'ipsecpsk', 'clearIpsecPsk', 'keephistory', 'createCert', 'certName', 'certCaref', 'certKeytype', 'certKeylen', 'certEcname', 'certDigest', 'certLifetime'],
	AccountsForm::AddUserCertificate->value => ['revision', 'user', 'certName', 'certCaref', 'certKeytype', 'certKeylen', 'certEcname', 'certDigest', 'certLifetime'],
	AccountsForm::RemoveUserCertificate->value => ['revision', 'user', 'refid'],
	AccountsForm::DeleteUsers->value => ['revision', 'names'],
	AccountsForm::SaveGroup->value => ['revision', 'existing', 'name', 'description', 'scope', 'members'],
	AccountsForm::DeleteGroups->value => ['revision', 'names'], AccountsForm::AddPrivileges->value => ['revision', 'target', 'name', 'privileges'],
	AccountsForm::RemovePrivilege->value => ['revision', 'target', 'name', 'privilege'], AccountsForm::ChangeOwnPassword->value => ['current', 'new', 'confirm']];
foreach (AccountsForm::cases() as $form) {
	checkAccounts(($commands[$form->value] ?? null) === $form, "{$form->value} is not a registered System command.");
	$schema = $form->schema();
	checkAccounts($schema['method'] === 'PUT' && $schema['encoding'] === 'json' && $schema['path'] === $form->path() && str_starts_with($form->path(), AccountsForm::PATH . '/')
		&& $schema['maxRequestBytes'] === FormInput::limits($schema)[0] && !isset($paths[$form->path()]), "Invalid registration for {$form->value}.");
	$paths[$form->path()] = true;
	checkAccounts(array_keys($schema['fields']) === $byCommand[$form->value], "The {$form->value} fields differ from the contract.");
	foreach ($schema['fields'] as $name => $field) {
		checkAccounts(is_bool($field['required'] ?? null), "Declare whether {$form->value}.$name is required.");
		ScalarInput::validateDescriptor($field);
	}
	FormConditions::register($schema['checks'] ?? [], $schema['fields']);
}
checkAccounts(AccountsForm::FleetConsent->permission() === ApiPermission::EditUserManager && AccountsForm::SaveUser->permission() === ApiPermission::EditUserManager && AccountsForm::DeleteUsers->permission() === ApiPermission::EditUserManager
	&& AccountsForm::SaveGroup->permission() === ApiPermission::EditGroupManager && AccountsForm::DeleteGroups->permission() === ApiPermission::EditGroupManager
	&& AccountsForm::AddPrivileges->permission() === ApiPermission::EditUserPrivileges && AccountsForm::RemovePrivilege->permission() === ApiPermission::EditUserPrivileges
	&& AccountsForm::ChangeOwnPassword->permission() === ApiPermission::ChangeOwnPassword, 'A command has the wrong write grant.');

// 4. The shared formats, in PHP (the browser twin is exercised by the Chromium tests).
foreach ([['accountName', ['alice', 'bob.old', 'a_b-c', str_repeat('a', 32), '.x'], ['', '-x', 'a b', 'a/b', str_repeat('a', 33), 'a<b', "a\n"]],
	['accountLocalGroupName', ['admins', 'all', 'ops-1', str_repeat('g', 16)], ['', '-g', 'a b', str_repeat('g', 17)]],
	['accountGroupName', ['Remote Ops', 'admins', 'a.b c', str_repeat('g', 64)], ['', ' x', '-x', 'x ', str_repeat('g', 65), 'a<b', "a\nb"]],
	['accountExpiry', ['', '12/31/2030', '2030-12-31', '01/01/1999'], ['13/01/2030', '12/32/2030', '1/1/2030', '12-31-2030', '2030/12/31', ' 12/31/2030', "12/31/2030\n"]],
	['privilegeId', ['page-all', 'user-config-readonly', 'api-firewall-rules-wan-read', 'a'], ['', '-x', 'a b', str_repeat('a', 129), 'a/b']]] as [$format, $good, $bad]) {
	$type = TextFormat::from($format);
	foreach ($good as $text) {
		checkAccounts($type->accepts($text), "$format must accept " . json_encode($text));
	}
	foreach ($bad as $text) {
		checkAccounts(!$type->accepts($text), "$format must refuse " . json_encode($text));
	}
}

// 5. Request validation straight from the descriptor, as the router applies it before the service runs.
$request = static function (AccountsForm $form, array|string $body, array $server = []) {
	$json = is_string($body) ? $body : json_encode($body, JSON_THROW_ON_ERROR);
	return FormInput::read($server + ['CONTENT_TYPE' => 'application/json', 'CONTENT_LENGTH' => (string)strlen($json)], $form->schema(), $json);
};
$refuse = static function (AccountsForm $form, array|string $body, int $status, string $field = '', array $server = []) use ($request): void {
	try {
		$request($form, $body, $server);
		throw new RuntimeException('An invalid request was accepted: ' . json_encode($body));
	} catch (FormError $error) {
		checkAccounts($error->status === $status && ($field === '' || isset($error->fields[$field])), "Expected $status/$field, got {$error->status}: " . json_encode($error->fields));
	}
};
$user = ['revision' => $rev, 'existing' => 'alice', 'name' => 'alice', 'fullName' => 'Alice Example', 'password' => '', 'passwordConfirm' => '', 'expires' => '12/31/2030',
	'disabled' => false, 'groups' => ['Remote Ops'], 'authorizedKeys' => "ssh-ed25519 AAAA alice\n"];
checkAccounts($request(AccountsForm::SaveUser, $user) === $user, 'A valid user request was changed by validation.');
foreach ([[['revision' => 'stale'], 'revision'], [['name' => ''], 'name'], [['name' => '-x'], 'name'], [['name' => 'a b'], 'name'], [['name' => str_repeat('a', 33)], 'name'],
	[['fullName' => "a\nb"], 'fullName'], [['password' => str_repeat('p', 73), 'passwordConfirm' => str_repeat('p', 73)], 'password'], [['expires' => '13/40/2030'], 'expires'],
	[['disabled' => 'no'], 'disabled'], [['groups' => 'admins'], 'groups'], [['groups' => ['a', 'a']], 'groups'], [['groups' => ['bad/name']], 'groups'],
	[['groups' => array_map(static fn(int $i): string => "g$i", range(1, 129))], 'groups'], [['authorizedKeys' => str_repeat('k', AccountsForm::MAX_KEY_BYTES + 1)], 'authorizedKeys'],
	[['existing' => str_repeat('a', 33)], 'existing']] as [$change, $field]) {
	$refuse(AccountsForm::SaveUser, $change + $user, 422, $field);
}
$refuse(AccountsForm::SaveUser, array_diff_key($user, ['password' => 1]), 422, 'password');
$refuse(AccountsForm::SaveUser, $user + ['uid' => '0'], 422);
$refuse(AccountsForm::SaveUser, '[]', 400);
$refuse(AccountsForm::SaveUser, $user, 415, '', ['CONTENT_TYPE' => 'text/plain']);
$refuse(AccountsForm::SaveUser, $user, 413, '', ['CONTENT_LENGTH' => (string)(AccountsForm::SaveUser->schema()['maxRequestBytes'] + 1)]);
$delete = ['revision' => $rev, 'names' => ['alice', 'bob.old']];
checkAccounts($request(AccountsForm::DeleteUsers, $delete) === $delete, 'A valid delete request changed.');
foreach ([['names' => []], ['names' => ['a', 'a']], ['names' => ['bad name']], ['names' => 'alice'],
	['names' => array_map(static fn(int $i): string => "u$i", range(1, 101))]] as $change) {
	$refuse(AccountsForm::DeleteUsers, $change + $delete, 422, 'names');
}
$group = ['revision' => $rev, 'existing' => '', 'name' => 'Remote Ops', 'description' => 'Operators', 'scope' => 'remote', 'members' => ['alice']];
checkAccounts($request(AccountsForm::SaveGroup, $group)['name'] === 'Remote Ops', 'A remote group name may contain spaces.');
checkAccounts($request(AccountsForm::SaveGroup, ['scope' => 'local', 'name' => 'ops-1'] + $group)['name'] === 'ops-1', 'A local group name is accepted.');
$refuse(AccountsForm::SaveGroup, ['scope' => 'local'] + $group, 422, 'name');
$refuse(AccountsForm::SaveGroup, ['scope' => 'local', 'name' => str_repeat('g', 17)] + $group, 422, 'name');
checkAccounts($request(AccountsForm::SaveGroup, ['scope' => 'remote', 'name' => str_repeat('g', 40)] + $group)['scope'] === 'remote', 'A remote group name may be long.');
$refuse(AccountsForm::SaveGroup, ['scope' => 'remote', 'name' => ' x'] + $group, 422, 'name');
$refuse(AccountsForm::SaveGroup, ['scope' => 'other'] + $group, 422, 'scope');
$refuse(AccountsForm::SaveGroup, ['members' => ['Remote Ops']] + $group, 422, 'members');
$refuse(AccountsForm::SaveGroup, ['description' => "a\tb"] + $group, 422, 'description');
$privs = ['revision' => $rev, 'target' => 'user', 'name' => 'alice', 'privileges' => ['page-all', 'page-status-services']];
checkAccounts($request(AccountsForm::AddPrivileges, $privs) === $privs, 'A valid add request changed.');
foreach ([['target' => 'host'], ['name' => ''], ['privileges' => []], ['privileges' => ['page-all', 'page-all']], ['privileges' => ['bad id']],
	['privileges' => array_map(static fn(int $i): string => "p$i", range(1, 129))]] as $change) {
	$refuse(AccountsForm::AddPrivileges, $change + $privs, 422, array_key_first($change));
}
$remove = ['revision' => $rev, 'target' => 'group', 'name' => 'Remote Ops', 'privilege' => 'page-status-services'];
checkAccounts($request(AccountsForm::RemovePrivilege, $remove) === $remove, 'A valid remove request changed.');
$refuse(AccountsForm::RemovePrivilege, ['privilege' => ['page-all']] + $remove, 422, 'privilege');
$password = ['current' => 'old-secret', 'new' => 'new-secret-1', 'confirm' => 'new-secret-1'];
checkAccounts($request(AccountsForm::ChangeOwnPassword, $password) === $password, 'A valid password request changed.');
foreach ([['current' => ''], ['new' => ''], ['new' => str_repeat('p', 73)], ['confirm' => 5]] as $change) {
	$refuse(AccountsForm::ChangeOwnPassword, $change + $password, 422, array_key_first($change));
}

// 6. execute(): the caller reaches the service, receipts are projected, errors map to public answers.
$directory = sys_get_temp_dir() . '/fs-accounts-routes-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
try {
	$store = new ConfigurationStore($directory);
	$secret = str_repeat('A', 43);
	$fixture = dirname(__DIR__) . '/tests/fixtures/accounts/pinned-users-ui.xml';
	/** A pinned-format configuration (admin uid 0, groups all/admins) with a REST API key for $owner holding $privileges. */
	$configuration = static function (string $owner, array $privileges, string $scope = '') use ($fixture, $secret): string {
		$document = new DOMDocument();
		$document->load($fixture);
		$path = new DOMXPath($document);
		foreach ($path->query("/freesense/system/user[name='$owner']/priv") as $old) {
			$old->parentNode->removeChild($old);
		}
		$entry = $path->query("/freesense/system/user[name='$owner']")->item(0);
		foreach (['page-system-restapi-keys', ...$privileges] as $grant) {
			$entry->appendChild($document->createElement('priv', $grant));
		}
		$key = $document->createElement('apitoken');
		foreach (['username' => $owner, 'id' => '000000000001', 'scopes' => $scope, 'hash' => hash('sha256', $secret)] as $name => $value) {
			$key->appendChild($document->createElement($name, $value));
		}
		$path->query('/freesense/restapi')->item(0)->appendChild($key);
		return $document->saveXML();
	};
	$store->save($configuration('alice', [$grants['users'], $grants['groups'], $grants['privs'], $grants['password']]));
	$fake = new FakeAccounts($fixture);
	$header = 'Bearer fsk_000000000001_' . $secret;
	$authorize = static fn(DOMDocument $doc): ApiIdentity => ApiIdentity::authenticate($doc, $header, time())
		?? throw new FormError(403, 'forbidden', 'Access changed. Sign in again.');
	$receipt = AccountsForm::SaveUser->execute($store, $user, $authorize, $fake);
	checkAccounts($receipt === ['message' => 'Saved.', 'revision' => str_repeat('d', 64)], 'The receipt must carry only message and revision.');
	[$call, $caller, $input] = $fake->calls[0];
	checkAccounts($call === 'saveUser' && $caller->name === 'alice' && $caller->uid === '2000' && !$caller->superuser()
		&& in_array($grants['users'], $caller->privileges, true) && $input === $user,
		'The service must receive the authenticated owner and the validated input.');
	$fake->calls = [];
	AccountsForm::DeleteUsers->execute($store, $delete, $authorize, $fake);
	AccountsForm::SaveGroup->execute($store, $group, $authorize, $fake);
	AccountsForm::DeleteGroups->execute($store, ['revision' => $rev, 'names' => ['Remote Ops']], $authorize, $fake);
	AccountsForm::AddPrivileges->execute($store, $privs, $authorize, $fake);
	AccountsForm::RemovePrivilege->execute($store, $remove, $authorize, $fake);
	AccountsForm::ChangeOwnPassword->execute($store, $password, $authorize, $fake);
	checkAccounts(array_column($fake->calls, 0) === ['deleteUsers', 'saveGroup', 'deleteGroups', 'addPrivileges', 'removePrivilege',
		'changeOwnPassword'], 'A command reached the wrong service method.');

	// The administrator is UID 0; a restricted key never inherits that.
	$store->save($configuration('admin', ['page-all', $grants['users']]));
	$fake->calls = [];
	AccountsForm::SaveUser->execute($store, $user, $authorize, $fake);
	checkAccounts($fake->calls[0][1]->uid === '0' && $fake->calls[0][1]->superuser(), 'The administrator must be a superuser.');
	$store->save($configuration('admin', ['page-all', $grants['users']], 'system.usermanager:write'));
	$fake->calls = [];
	AccountsForm::SaveUser->execute($store, $user, $authorize, $fake);
	checkAccounts($fake->calls[0][1]->uid === null && $fake->calls[0][1]->superuser() === true, 'A scoped key must not carry UID 0 (page-all still counts as a held privilege).');
	$store->save($configuration('alice', [$grants['users'], $grants['groups'], $grants['privs'], $grants['password']]));

	$denied = static function (DOMDocument $doc): ApiIdentity {
		throw new FormError(403, 'forbidden', 'The grant was withdrawn.');
	};
	$fake->calls = [];
	foreach (AccountsForm::cases() as $form) {
		try {
			$form->execute($store, $request($form, match ($form) {
				AccountsForm::FleetConsent => ['revision' => $rev, 'enabled' => true],
				AccountsForm::SaveUser => $user, AccountsForm::DeleteUsers, AccountsForm::DeleteGroups => $delete, AccountsForm::SaveGroup => $group,
				AccountsForm::AddPrivileges => $privs, AccountsForm::RemovePrivilege => $remove, AccountsForm::ChangeOwnPassword => $password,
				AccountsForm::AddUserCertificate => ['revision' => $rev, 'user' => 'bob', 'certName' => 'c', 'certCaref' => '0123456789abc'],
				AccountsForm::RemoveUserCertificate => ['revision' => $rev, 'user' => 'bob', 'refid' => '0123456789abc'],
			}), $denied, $fake);
			throw new RuntimeException('A withdrawn grant still wrote.');
		} catch (FormError $error) {
			checkAccounts($error->status === 403, 'Revocation must answer 403.');
		}
	}
	checkAccounts($fake->calls === [], 'The service ran before the grant was rechecked.');

	$fail = static function (Throwable $failure, callable $call) use ($fake): FormError {
		$fake->failure = $failure;
		try {
			$call();
		} catch (FormError $error) {
			return $error;
		} finally {
			$fake->failure = null;
		}
		throw new RuntimeException('The service failure was not reported.');
	};
	$save = static fn() => AccountsForm::SaveUser->execute($store, $user, $authorize, $fake);
	$error = $fail(new AccountRefused(new Refusal(403, 'Only privileges the current user holds can be granted. Not held: page-all.')), $save);
	checkAccounts($error->status === 403 && $error->reason === 'privilege_escalation' && str_contains($error->getMessage(), 'Not held: page-all'),
		'An escalation refusal must answer 403 with its reason.');
	$error = $fail(new AccountRefused(new Refusal(409, 'The last member of the admins group cannot be removed from it.')), $save);
	checkAccounts($error->status === 409 && $error->reason === 'account_protected' && str_contains($error->getMessage(), 'last member'), 'A protected account must answer 409.');
	$error = $fail(new InvalidField('password', 'The password must be at least 8 characters long.'), $save);
	checkAccounts($error->status === 422 && $error->fields === ['password' => 'The password must be at least 8 characters long.'], 'A password error must sit on the password field.');
	foreach (['expires', 'groups', 'groups.2', 'authorizedKeys', 'name', 'fullName'] as $field) {
		checkAccounts($fail(new InvalidField($field, 'Not valid.'), $save)->fields === [$field => 'Not valid.'], "The $field error was not public.");
	}
	foreach (['internal.path', 'hash', 'groups.', 'Password'] as $field) {
		$error = $fail(new InvalidField($field, 'private detail /etc/master.passwd'), $save);
		checkAccounts($error->status === 422 && $error->fields === [] && !str_contains($error->getMessage(), 'private'), "Unregistered field $field leaked.");
	}
	$error = $fail(new DomainException('The accounts changed. Reload before saving.'), $save);
	checkAccounts($error->status === 409 && $error->reason === 'revision_conflict'
		&& $error->getMessage() === 'The accounts changed. Reload before saving.', 'A stale revision must answer 409.');
	$error = $fail(new RuntimeException('pw usermod: /etc/master.passwd locked'), $save);
	checkAccounts($error->status === 503 && $error->reason === 'apply_failed' && !str_contains($error->getMessage(), 'pw ')
		&& str_contains($error->getMessage(), 'previous accounts were restored'),
		'An OS failure must be reported without diagnostics.');
	$error = $fail(new OutOfBoundsException('private: no user'), $save);
	checkAccounts($error->status === 404 && !str_contains($error->getMessage(), 'private'), 'An unknown account must answer 404.');

	// Typing a password twice is checked before the service runs; a non-local owner cannot use the password page.
	$fake->calls = [];
	try {
		AccountsForm::SaveUser->execute($store, ['password' => 'one-secret-1', 'passwordConfirm' => 'two-secret-2'] + $user, $authorize, $fake);
		throw new RuntimeException('A mismatched confirmation reached the service.');
	} catch (FormError $error) {
		checkAccounts($error->status === 422 && isset($error->fields['passwordConfirm']) && $fake->calls === [], 'A mismatched confirmation must be a field error.');
	}
	try {
		AccountsForm::ChangeOwnPassword->execute($store, ['confirm' => 'other-secret-2'] + $password, $authorize, $fake);
		throw new RuntimeException('A mismatched password confirmation reached the service.');
	} catch (FormError $error) {
		checkAccounts($error->status === 422 && isset($error->fields['confirm']) && $fake->calls === [], 'A mismatched confirmation must be a field error.');
	}

	// 7. Router: authenticate and authorize before the service is built or the body parsed; secrets never leave in a read.
	$built = 0;
	$router = new ManagementRouter($prefix, $directory, '', '', 0, accounts: static function (ConfigurationStore $given) use (&$built, $fake) {
		$built++;
		return $fake;
	});
	$call = static function (string $method, string $uri, array $extra = []) use ($router, $header): array {
		return $router->dispatch(array_merge(['HTTP_HOST' => '127.0.0.1:8080', 'SERVER_PORT' => 8080, 'REMOTE_ADDR' => '127.0.0.1',
			'REQUEST_METHOD' => $method, 'REQUEST_URI' => $uri, 'HTTP_AUTHORIZATION' => $header], $extra))->packet();
	};
	$fake->calls = [];
	$list = $call('GET', AccountsView::USERS);
	checkAccounts($list['status'] === 200 && $list['body']['data']['revision'] === $rev && count($list['body']['data']['users']) === 3,
		'The user list failed: ' . substr(json_encode($list), 0, 600));
	$names = array_column($list['body']['data']['users'], 'name');
	checkAccounts($names === ['admin', 'alice', 'bob.old'], 'The pinned users must be listed.');
	$alice = $list['body']['data']['users'][1];
	checkAccounts($alice['fullName'] === 'Alice <b>Example</b>' && $alice['expires'] === '12/31/2030' && $alice['groups'] === ['Remote Ops']
		&& $list['body']['data']['users'][2]['disabled'] === true
		&& $list['body']['data']['users'][0]['canDelete'] === false, 'The pinned user fields must display unchanged.');
	checkAccounts(!str_contains(json_encode($list['body']), 'must be scrubbed') && !str_contains(json_encode($list['body']), 'hash'), 'A hash left in a read.');
	$groups = $call('GET', AccountsView::GROUPS)['body']['data'];
	checkAccounts(array_column($groups['groups'], 'name') === ['all', 'admins', 'Remote Ops'] && $groups['groups'][2]['members'] === ['alice']
		&& $groups['groups'][0]['canDelete'] === false && !str_contains(json_encode($groups), 'scrubbed'), 'The pinned groups must be listed.');
	$detail = $call('GET', AccountsView::USER . '?name=alice');
	checkAccounts($detail['status'] === 200 && $detail['body']['data']['name'] === 'alice' && !str_contains(json_encode($detail['body']), 'scrubbed'), 'The user detail failed.');
	checkAccounts($call('GET', AccountsView::GROUP . '?name=Remote%20Ops')['body']['data']['name'] === 'Remote Ops', 'The group detail failed for a name with a space.');
	checkAccounts($call('GET', AccountsView::PRIVILEGES)['body']['data']['privileges'][0]['id'] === 'page-status-services', 'The catalogue read failed.');
	$missing = $call('GET', AccountsView::USER . '?name=nobody');
	checkAccounts($missing['status'] === 404 && !str_contains(json_encode($missing['body']), 'private'), 'An unknown user must answer 404 without detail.');
	checkAccounts($call('GET', AccountsView::USER)['status'] === 400 && $call('GET', AccountsView::USERS . '?x=1')['status'] === 400
		&& $call('GET', AccountsView::USERS, ['REQUEST_METHOD' => 'POST'])['status'] === 405,
		'Reads must refuse missing names, queries and other methods.');
	$fake->failure = new RuntimeException('pw crashed at /etc/master.passwd');
	$down = $call('GET', AccountsView::USERS);
	$fake->failure = null;
	checkAccounts($down['status'] === 503 && !str_contains(json_encode($down['body']), 'master.passwd'), 'A read failure leaked native detail.');
	$fake->failure = new AccountRefused(new Refusal(403, 'No page grant.'));
	checkAccounts($call('GET', AccountsView::USERS)['status'] === 403, 'A service refusal on a read must answer 403.');
	$fake->failure = null;
	foreach (AccountsView::PAGES as $path) {
		$shell = $call('GET', $path);
		checkAccounts($shell['status'] === 200 && $shell['type'] === 'text/html', "The page URL $path must open the shell.");
	}
	$session = $call('GET', '/api/v1/session')['body']['data']['permissions'];
	checkAccounts(($session['userManager'] ?? false) && ($session['groupManager'] ?? false) && ($session['userPrivileges'] ?? false) && ($session['ownPassword'] ?? false),
		'The session must announce the User Manager pages.');

	// Another grant, another scope or no grant reaches nothing, and the service stays unbuilt.
	$built = 0;
	$fake->calls = [];
	foreach ([[$configuration('alice', [$grants['groups']]), 'only the group grant', [AccountsView::USERS, AccountsView::USER . '?name=alice'], AccountsForm::SaveUser],
		[$configuration('alice', [$grants['users']]), 'only the user grant', [AccountsView::GROUPS, AccountsView::PRIVILEGES], AccountsForm::SaveGroup],
		[$configuration('alice', [$grants['users'], $grants['groups']]), 'no privilege page grant', [AccountsView::PRIVILEGES], AccountsForm::AddPrivileges],
		[$configuration('alice', ['page-status-services']), 'no grant', [AccountsView::USERS, AccountsView::GROUPS, AccountsView::PRIVILEGES], AccountsForm::ChangeOwnPassword],
		[$configuration('alice', [$grants['users']], 'interfaces.nicsettings:write'), 'a foreign scope', [AccountsView::USERS],
			AccountsForm::SaveUser]] as [$xml, $why, $reads, $write]) {
		$store->save($xml);
		foreach ($reads as $uri) {
			checkAccounts($call('GET', $uri)['status'] === 403, "A User Manager read admitted $why.");
		}
		checkAccounts($call('PUT', $write->path())['status'] === 403, "A User Manager write admitted $why.");
	}
	// A read-only owner reads everything granted and is offered no command.
	$store->save($configuration('alice', [$grants['users'], $grants['groups'], $grants['privs'], $grants['password'], 'user-config-readonly']));
	checkAccounts($call('GET', AccountsView::USERS)['status'] === 200 && $call('GET', AccountsView::GROUPS)['status'] === 200
		&& $call('GET', AccountsView::PRIVILEGES)['status'] === 200,
		'A read-only owner must be able to read.');
	foreach (AccountsForm::cases() as $form) {
		checkAccounts($call('PUT', $form->path())['status'] === 403, 'A read-only owner reached a User Manager write.');
	}
	$operations = (array)$call('GET', '/api/v1/forms')['body']['data']['operations'];
	foreach (AccountsForm::cases() as $form) {
		checkAccounts(!isset($operations[$form->value]), "A read-only owner was offered {$form->value}.");
	}
	checkAccounts($built === 3 && count($fake->calls) === 3, 'The service was built for something other than the granted reads.');
	$built = 0;
	$unauthenticated = $router->dispatch(['HTTP_HOST' => '127.0.0.1:8080', 'SERVER_PORT' => 8080, 'REMOTE_ADDR' => '127.0.0.1',
		'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => AccountsView::USERS])->packet();
	checkAccounts($unauthenticated['status'] === 401 && $built === 0, 'An anonymous User Manager read was served.');

	// The forms registry lists a command only to an owner whose grant allows it.
	$store->save($configuration('alice', [$grants['users'], $grants['password']]));
	$operations = (array)$call('GET', '/api/v1/forms')['body']['data']['operations'];
	checkAccounts(isset($operations['saveAccountUser'], $operations['deleteAccountUsers'], $operations['changeOwnPassword'])
		&& !isset($operations['saveAccountGroup']) && !isset($operations['addAccountPrivileges']) && $operations['saveAccountUser']['path'] === AccountsForm::PATH . '/users/save',
		'The registry must offer exactly the commands the grants allow.');
	echo "User Manager grants, routes, formats, registered commands, request limits, caller identity, refusal mapping and pinned-format reads passed.\n";
} finally {
	foreach (glob("$directory/*") as $file) {
		is_dir($file) ? array_map('unlink', glob("$file/*")) && rmdir($file) : unlink($file);
	}
	rmdir($directory);
}
