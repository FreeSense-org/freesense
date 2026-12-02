<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Accounts;

use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Auth\TwoFactor\TwoFactorAccounts;
use FreeSense\Auth\TwoFactor\TwoFactorAdministration;
use FreeSense\Auth\TwoFactor\TwoFactorState;
use FreeSense\Auth\SessionKeys;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationHistory;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\Ha\HaSyncPassword;
use FreeSense\System\Ssh\SshTwoFactorService;
use FreeSense\Validation\InvalidField;
use FreeSense\Web\UserProfiles;
use InvalidArgumentException;
use OutOfBoundsException;
use RuntimeException;
use Throwable;

/**
 * System > User Manager: users, groups, privileges and the own password (see AccountOperations).
 *
 * A write holds the configuration lock for the whole change. It edits the configuration document, applies the result to
 * the FreeBSD accounts (AccountOs) and only then lets the store commit. A failed apply leaves the committed
 * configuration untouched and the accounts as they were; a failed commit puts the accounts back as well.
 * The rules of AccountGuard are checked inside the lock against the document being edited.
 *
 * REST API keys: deleting a user removes its keys (a new user of the same name never inherits them), renaming keeps
 * them. A password change leaves them working, as the pinned local_user_set_password() does (it revokes WebUI
 * sessions through session_generation, not independent API keys).
 */
final readonly class AccountService implements AccountOperations {
	public const string STALE = 'Users and groups changed. Reload before saving.';
	public const string USERS = 'page-system-usermanager';
	public const string GROUPS = 'page-system-groupmanager';
	public const string PRIVILEGES = 'page-system-usermanager-addprivs';
	public const string PASSWORD = 'page-system-usermanager-passwordmg';
	public const string READ_ONLY = 'user-config-readonly';
	public const int BULK_LIMIT = 100;
	private const array CERT_FIELDS = ['certName', 'certCaref', 'certKeytype', 'certKeylen', 'certEcname', 'certDigest', 'certLifetime'];
	private const int TEXT_LIMIT = 128;

	private PrivilegeCatalog $catalog;
	private Closure $clock;

	public function __construct(
		private ConfigurationStore $store,
		private AccountOs $os,
		private PasswordHasher $hasher = new BcryptHasher(),
		?PrivilegeCatalog $catalog = null,
		?Closure $clock = null,
		private AccountNameRules $names = new AccountNameRules(),
		private PasswordPolicy $policy = new PasswordPolicy(),
		private AccountExpiry $expiry = new AccountExpiry(),
		private SshKeyRules $keys = new SshKeyRules(),
		private ?UserCertificates $userCertificates = null,
		private ?SshTwoFactorService $sshTwoFactor = null,
	) {
		$this->catalog = $catalog ?? PrivilegeCatalog::standard();
		$this->clock = $clock ?? time(...);
	}

	// ---- reads ----

	public function users(PrivilegeHolder $caller): array {
		$this->allow($caller, self::USERS);
		$accounts = new AccountDocument($this->store->document());
		$snapshot = $accounts->snapshot();
		$guard = new AccountGuard($snapshot);
		$writable = $this->writable($caller, self::USERS);
		$now = ($this->clock)();
		$rows = [];
		$factors = new TwoFactorAccounts($this->store->document());
		$shells = [];
		foreach ($accounts->users() as $user) {
			$shells[basename(AccountOs::shellFor($snapshot->userPrivileges($this->plain($user)), $user['disabled'], $user['uid'])[0])] = true;
			$rows[] = [
				'name' => $user['name'], 'fullName' => $user['fullname'] ?? $user['descr'], 'scope' => $user['scope'],
				'disabled' => $user['disabled'], 'expires' => $user['expires'], 'expired' => $this->expiry->expired($user['expires'], $now),
				'groups' => $this->groupNames($snapshot, $user['uid']),
				'privilegeCount' => count($snapshot->userPrivileges($this->plain($user))),
				'apiKeys' => $accounts->apiKeys($user['name']),
				'twoFactor' => ['enrolled' => $factors->enrolled($user['name']), 'required' => $factors->required($user['name'])],
				'canEdit' => $writable && $guard->manageUserRefusal($caller, $user['name']) === null,
				'canDelete' => $writable && $guard->deleteUserRefusal($caller, $user['name']) === null,
			];
		}
		usort($rows, static fn(array $a, array $b): int => strcasecmp($a['name'], $b['name']));
		return ['revision' => $accounts->revision(), 'users' => $rows,
			'shellPrograms' => array_values(array_intersect(['scponly', 'scponlyc', 'ssh_tunnel_shell'], array_keys($shells))), 'certificateAuthorities' => $writable ? $this->certs()->authorities($this->store->document()) : []];
	}

	public function user(PrivilegeHolder $caller, string $name): array {
		$this->allow($caller, self::USERS);
		$accounts = new AccountDocument($this->store->document());
		$user = $accounts->user($name) ?? throw new OutOfBoundsException('Unknown user.');
		$snapshot = $accounts->snapshot();
		$guard = new AccountGuard($snapshot);
		$writable = $this->writable($caller, self::USERS);
		$factors = new TwoFactorAccounts($this->store->document());
		$privileges = [];
		foreach ($user['priv'] as $id) {
			$privileges[] = $this->catalog->describe($id) + ['source' => 'direct'];
		}
		foreach ($snapshot->groups as $group) {
			if ($group['name'] === AccountSnapshot::ALL_GROUP || in_array($user['uid'], $group['members'], true)) {
				foreach ($group['priv'] as $id) {
					$privileges[] = $this->catalog->describe($id) + ['source' => $group['name']];
				}
			}
		}
		return [
			'revision' => $accounts->revision(), 'name' => $user['name'], 'fullName' => $user['fullname'] ?? $user['descr'],
			'descr' => $user['descr'], 'scope' => $user['scope'], 'disabled' => $user['disabled'], 'expires' => $user['expires'],
			'expired' => $this->expiry->expired($user['expires'], ($this->clock)()),
			'groups' => $this->groupNames($snapshot, $user['uid']), 'directPrivileges' => $user['priv'], 'privileges' => $privileges,
			'authorizedKeys' => $this->keys->count($user['keys']), 'authorizedKeysText' => $user['keys'],
			'ipsecPskSet' => $user['ipsecpsk'] !== '', 'keepHistory' => $user['keephistory'],
			'certificates' => $user['certs'] === [] ? [] : $this->certs()->rows($this->store->document(), $user['certs'], ($this->clock)()),
			'certificateAuthorities' => $writable ? $this->certs()->authorities($this->store->document()) : [],
			'apiKeys' => $accounts->apiKeys($user['name']), 'self' => $caller->name === $user['name'],
			'twoFactor' => ['enrolled' => $factors->enrolled($user['name']), 'required' => $factors->required($user['name']),
				'marked' => $factors->marked('user', $user['name']), 'requiredBy' => $factors->requiringGroups($user['name']),
				'recoveryRemaining' => $factors->recoveryRemaining($user['name']), 'revision' => TwoFactorAdministration::revision($this->store->document())],
			'canEdit' => $writable && $guard->manageUserRefusal($caller, $user['name']) === null,
			'canDelete' => $writable && $guard->deleteUserRefusal($caller, $user['name']) === null,
		];
	}

	public function groups(PrivilegeHolder $caller): array {
		$this->allow($caller, self::GROUPS);
		$accounts = new AccountDocument($this->store->document());
		$guard = new AccountGuard($accounts->snapshot());
		$writable = $this->writable($caller, self::GROUPS);
		$rows = [];
		foreach ($accounts->groups() as $group) {
			$rows[] = $this->groupRow($accounts, $group) + [
				'canEdit' => $writable && $guard->manageGroupRefusal($caller, $group['name']) === null,
				'canDelete' => $writable && $guard->deleteGroupRefusal($caller, $group['name']) === null,
			];
		}
		usort($rows, static fn(array $a, array $b): int => strcasecmp($a['name'], $b['name']));
		return ['revision' => $accounts->revision(), 'groups' => $rows];
	}

	public function group(PrivilegeHolder $caller, string $name): array {
		$this->allow($caller, self::GROUPS);
		$accounts = new AccountDocument($this->store->document());
		$group = $accounts->group($name) ?? throw new OutOfBoundsException('Unknown group.');
		$guard = new AccountGuard($accounts->snapshot());
		$writable = $this->writable($caller, self::GROUPS);
		return $this->groupRow($accounts, $group) + [
			'revision' => $accounts->revision(), 'gid' => $group['gid'],
			'directPrivileges' => $group['priv'],
			'privileges' => array_map(fn(string $id): array => $this->catalog->describe($id), $group['priv']),
			'canEdit' => $writable && $guard->manageGroupRefusal($caller, $name) === null,
			'canDelete' => $writable && $guard->deleteGroupRefusal($caller, $name) === null,
		];
	}

	public function privileges(PrivilegeHolder $caller): array {
		$this->allow($caller, [self::USERS, self::GROUPS, self::PRIVILEGES]);
		return $this->catalog->assignable($caller);
	}

	// ---- writes ----

	/** Optional guards run inside the same writer transaction as native validation and configuration commit. */
	public function saveUser(PrivilegeHolder $caller, #[\SensitiveParameter] array $input, ?Closure $authorize = null, ?Closure $record = null): array {
		$this->allow($caller, self::USERS, true);
		self::only($input, ['revision', 'existing', 'name', 'fullName', 'descr', 'password', 'passwordConfirm', 'expires', 'disabled', 'groups', 'authorizedKeys',
			'ipsecpsk', 'clearIpsecPsk', 'keephistory', 'createCert', ...self::CERT_FIELDS]);
		$revision = self::revision($input);
		$existing = self::text($input, 'existing', 32, true);
		$name = self::text($input, 'name', 32);
		if (($error = $this->names->userNameError($name)) !== null) {
			throw new InvalidField('name', $error);
		}
		$fullName = self::text($input, 'fullName', self::TEXT_LIMIT, true);
		$descr = $fullName !== '' ? $fullName : self::text($input, 'descr', self::TEXT_LIMIT, true);
		$password = self::text($input, 'password', 1024, true, 'secret');
		if ($password !== '' || $existing === '') {
			$errors = $password === '' ? ['Enter a password.'] : $this->policy->errors($name, $password);
			if ($errors !== []) {
				throw new InvalidField('password', implode(' ', $errors));
			}
		}
		if ($password !== self::text($input, 'passwordConfirm', 1024, true, 'secret')) {
			throw new InvalidField('passwordConfirm', 'The passwords do not match.');
		}
		try {
			$expires = $this->expiry->normalize(self::text($input, 'expires', 32, true));
		} catch (InvalidArgumentException $error) {
			throw new InvalidField('expires', $error->getMessage());
		}
		$disabled = self::flag($input, 'disabled');
		$groups = self::list($input, 'groups', 200);
		try {
			$keys = $this->keys->normalize(self::text($input, 'authorizedKeys', SshKeyRules::MAX_KEYS * SshKeyRules::MAX_LINE, true, 'multiline'));
		} catch (InvalidArgumentException $error) {
			throw new InvalidField('authorizedKeys', $error->getMessage());
		}
		$ipsec = self::text($input, 'ipsecpsk', 256, true, 'secret');
		if (preg_match('/\A[\x20-\x7e]*\z/', $ipsec) !== 1) {
			throw new InvalidField('ipsecpsk', 'The IPsec pre-shared key contains invalid characters.');
		}
		$ipsecChange = self::flag($input, 'clearIpsecPsk') ? '' : ($ipsec === '' ? null : $ipsec);
		$history = array_key_exists('keephistory', $input) ? self::flag($input, 'keephistory') : null;
		$certificate = self::flag($input, 'createCert') && $existing === '' ? $this->certificateRequest($input) : null;
		$hash = $password === '' ? null : $this->hasher->hash($password);
		$profile = [];
		$result = $this->transact(function (AccountDocument $accounts, DOMDocument $document) use ($caller, $revision, $existing, $name, $descr,
			$expires, $disabled, $groups, $keys, $hash, $ipsecChange, $history, $certificate, $password, &$profile, $authorize, $record): string {
			if ($authorize !== null) $authorize($document);
			self::requireRevision($accounts, $revision);
			$snapshot = $accounts->snapshot();
			$was = $existing === '' ? null : $existing;
			if ($name !== $was && $snapshot->user($name) !== null) {
				throw new InvalidField('name', 'Another entry with the same username already exists.');
			}
			if ($name !== $was && $this->os->reserved($name)) {
				throw new InvalidField('name', 'That username is reserved by the system.');
			}
			$groups = array_values(array_diff(array_unique($groups), [AccountSnapshot::ALL_GROUP]));
			foreach ($groups as $group) {
				if (($found = $snapshot->group($group)) === null || $found['scope'] === 'remote') {
					throw new InvalidField('groups', 'One or more invalid groups was submitted.');
				}
			}
			$direct = $was === null ? [] : ($snapshot->user($was)['priv'] ?? []);
			$this->refuse((new AccountGuard($snapshot))->saveUserRefusal($caller, $was, $name, $disabled, $groups, $direct));
			$uid = $accounts->saveUser($was, ['name' => $name, 'descr' => $descr, 'expires' => $expires, 'disabled' => $disabled,
				'keys' => $keys, 'hash' => $hash, 'ipsecpsk' => $ipsecChange, 'keephistory' => $history]);
			if ($certificate !== null) {
				$accounts->linkCertificate($name, $this->certs()->issue($document, $name, $certificate, ($this->clock)()));
			}
			$accounts->setMemberships($uid, $groups);
			if ($record !== null) $record($document,$uid);
			HaSyncPassword::remember($document, $name, $password);
			$profile = [$was === null ? null : UserProfiles::owner($was, $snapshot->user($was)['uid'] ?: null), UserProfiles::owner($name, $uid !== '' ? $uid : null)];
			return ($was === null ? 'Created' : 'Saved') . " user {$name}.";
		});
		if ($existing !== '' && $existing !== $name) (new TwoFactorState($this->store->directory))->forget($existing);
		// The profile record follows the account: created with it and kept through a rename.
		[$from, $to] = $profile;
		try {
			if ($from === null) UserProfiles::ensure($this->store->directory, $to);
			else UserProfiles::move($this->store->directory, $from, $to);
		} catch (Throwable) {
			// Without a record the account simply uses the default profile.
		}
		return $result;
	}

	public function addUserCertificate(PrivilegeHolder $caller, array $input): array {
		$this->allow($caller, self::USERS, true);
		self::only($input, ['revision', 'user', ...self::CERT_FIELDS]);
		$revision = self::revision($input);
		$user = self::text($input, 'user', 32);
		$request = $this->certificateRequest($input);
		return $this->transact(function (AccountDocument $accounts, DOMDocument $document) use ($caller, $revision, $user, $request): string {
			self::requireRevision($accounts, $revision);
			if ($accounts->user($user) === null) {
				throw new OutOfBoundsException('Unknown user.');
			}
			$this->refuse((new AccountGuard($accounts->snapshot()))->manageUserRefusal($caller, $user));
			$accounts->linkCertificate($user, $this->certs()->issue($document, $user, $request, ($this->clock)()));
			return "Created the certificate \"{$request['name']}\" for user {$user}.";
		});
	}

	public function removeUserCertificate(PrivilegeHolder $caller, array $input): array {
		$this->allow($caller, self::USERS, true);
		self::only($input, ['revision', 'user', 'refid']);
		$revision = self::revision($input);
		$user = self::text($input, 'user', 32);
		$refid = self::text($input, 'refid', 13);
		return $this->transact(function (AccountDocument $accounts) use ($caller, $revision, $user, $refid): string {
			self::requireRevision($accounts, $revision);
			if ($accounts->user($user) === null) {
				throw new OutOfBoundsException('Unknown user.');
			}
			$this->refuse((new AccountGuard($accounts->snapshot()))->manageUserRefusal($caller, $user));
			if (!in_array($refid, $accounts->certificates($user), true)) {
				throw new InvalidField('refid', 'This certificate is not associated with the user.');
			}
			$accounts->unlinkCertificate($user, $refid);
			return "Removed the certificate association from user {$user}. The certificate itself was kept.";
		});
	}

	public function deleteUsers(PrivilegeHolder $caller, array $input): array {
		$this->allow($caller, self::USERS, true);
		self::only($input, ['revision', 'names']);
		$revision = self::revision($input);
		$names = self::names($input, 'names');
		$owners = [];
		$result = $this->transact(function (AccountDocument $accounts) use ($caller, $revision, $names, &$owners): string {
			self::requireRevision($accounts, $revision);
			foreach ($names as $name) {
				$this->refuse((new AccountGuard($accounts->snapshot()))->deleteUserRefusal($caller, $name));
				$uid = $accounts->snapshot()->user($name)['uid'] ?? '';
				$owners[] = UserProfiles::owner($name, $uid !== '' ? $uid : null);
				$accounts->deleteUser($name);
			}
			return count($names) === 1 ? "Deleted user {$names[0]}." : 'Deleted ' . count($names) . ' users.';
		});
		foreach ($owners as $owner) UserProfiles::remove($this->store->directory, $owner);
		$state = new TwoFactorState($this->store->directory);
		foreach ($names as $name) $state->forget($name);
		return $result;
	}

	public function saveGroup(PrivilegeHolder $caller, array $input): array {
		$this->allow($caller, self::GROUPS, true);
		self::only($input, ['revision', 'existing', 'name', 'description', 'scope', 'members']);
		$revision = self::revision($input);
		$existing = self::text($input, 'existing', 64, true);
		$name = self::text($input, 'name', 64);
		$scope = self::text($input, 'scope', 16);
		if ($existing === '' && !in_array($scope, ['local', 'remote'], true)) {
			throw new InvalidField('scope', 'The group scope must be local or remote.');
		}
		$description = self::text($input, 'description', 255, true);
		$members = self::list($input, 'members', 5000);
		return $this->transact(function (AccountDocument $accounts, DOMDocument $document) use ($caller, $revision, $existing, $name, $scope, $description, $members): string {
			self::requireRevision($accounts, $revision);
			$snapshot = $accounts->snapshot();
			$was = $existing === '' ? null : $existing;
			$current = $was === null ? null : $snapshot->group($was);
			if ($was !== null && $current === null) {
				$this->refuse(new Refusal(409, "No such group {$was}."));
			}
			$scope = $current !== null && $current['scope'] === 'system' ? 'system' : (in_array($scope, ['local', 'remote'], true) ? $scope : 'local');
			if (($error = $this->names->groupNameError($name, $scope)) !== null) {
				throw new InvalidField('name', $error);
			}
			if ($name !== $was && $snapshot->group($name) !== null) {
				throw new InvalidField('name', 'Another entry with the same group name already exists.');
			}
			$uids = [];
			foreach (array_unique($members) as $member) {
				$user = $snapshot->user($member);
				if ($user === null || $user['uid'] === '') {
					throw new InvalidField('members', "Unknown user {$member}.");
				}
				$uids[] = $user['uid'];
			}
			if ($scope === 'remote' && $uids !== []) {
				throw new InvalidField('members', 'A remote group has no local members.');
			}
			$this->refuse((new AccountGuard($snapshot))->saveGroupRefusal($caller, $was, $name, $uids));
			// Joining or leaving a group that requires two-factor authentication changes how that user signs in.
			if ($was !== null && (new TwoFactorAccounts($document))->marked('group', $was)) {
				$moved = [...array_diff($uids, $current['members']), ...array_diff($current['members'], $uids)];
				$this->refuse((new AccountGuard($snapshot))->reachRefusal($caller, array_values($moved)));
			}
			$accounts->saveGroup($was, ['name' => $name, 'description' => $description, 'scope' => $scope, 'members' => $uids]);
			return ($was === null ? 'Created' : 'Saved') . " group {$name}.";
		});
	}

	public function deleteGroups(PrivilegeHolder $caller, array $input): array {
		$this->allow($caller, self::GROUPS, true);
		self::only($input, ['revision', 'names']);
		$revision = self::revision($input);
		$names = self::names($input, 'names');
		return $this->transact(function (AccountDocument $accounts, DOMDocument $document) use ($caller, $revision, $names): string {
			self::requireRevision($accounts, $revision);
			foreach ($names as $name) {
				$this->refuse((new AccountGuard($accounts->snapshot()))->deleteGroupRefusal($caller, $name));
				if ((new TwoFactorAccounts($document))->marked('group', $name)) {
					$this->refuse((new AccountGuard($accounts->snapshot()))->membersRefusal($caller, $name));
				}
				$accounts->deleteGroup($name);
			}
			return count($names) === 1 ? "Deleted group {$names[0]}." : 'Deleted ' . count($names) . ' groups.';
		});
	}

	public function addPrivileges(PrivilegeHolder $caller, array $input): array {
		$this->allow($caller, self::PRIVILEGES, true);
		self::only($input, ['revision', 'target', 'name', 'privileges']);
		$revision = self::revision($input);
		[$target, $name] = self::target($input);
		$privileges = array_values(array_unique(self::list($input, 'privileges', 500)));
		if ($privileges === []) {
			throw new InvalidField('privileges', 'Select at least one privilege.');
		}
		foreach ($privileges as $id) {
			if (!$this->catalog->known($id)) {
				throw new InvalidField('privileges', "Unknown privilege {$id}.");
			}
		}
		return $this->transact(function (AccountDocument $accounts) use ($caller, $revision, $target, $name, $privileges): string {
			self::requireRevision($accounts, $revision);
			$guard = new AccountGuard($accounts->snapshot());
			$this->refuse($target === 'user'
				? ($guard->manageUserRefusal($caller, $name) ?? $guard->grantRefusal($caller, $privileges))
				: $guard->addGroupPrivilegesRefusal($caller, $name, $privileges));
			$current = $accounts->snapshot();
			$direct = $target === 'user' ? $current->user($name)['priv'] : $current->group($name)['priv'];
			$accounts->setPrivileges($target, $name, array_values(array_unique([...$direct, ...$privileges])));
			return 'Added ' . count($privileges) . ' ' . (count($privileges) === 1 ? 'privilege' : 'privileges') . " to {$target} {$name}.";
		});
	}

	public function removePrivilege(PrivilegeHolder $caller, array $input): array {
		$this->allow($caller, self::PRIVILEGES, true);
		self::only($input, ['revision', 'target', 'name', 'privilege']);
		$revision = self::revision($input);
		[$target, $name] = self::target($input);
		$privilege = self::text($input, 'privilege', 128);
		return $this->transact(function (AccountDocument $accounts) use ($caller, $revision, $target, $name, $privilege): string {
			self::requireRevision($accounts, $revision);
			$snapshot = $accounts->snapshot();
			$guard = new AccountGuard($snapshot);
			$this->refuse($target === 'user' ? $guard->manageUserRefusal($caller, $name) : $guard->manageGroupRefusal($caller, $name));
			$direct = $target === 'user' ? $snapshot->user($name)['priv'] : $snapshot->group($name)['priv'];
			if (!in_array($privilege, $direct, true)) {
				throw new InvalidField('privilege', 'This privilege is not assigned directly.');
			}
			if ($target === 'group' && $name === AccountSnapshot::ADMIN_GROUP && $privilege === PrivilegeHolder::ALL_PAGES) {
				$this->refuse(new Refusal(409, 'The ' . PrivilegeHolder::ALL_PAGES . ' privilege cannot be removed from the ' . AccountSnapshot::ADMIN_GROUP . ' group.'));
			}
			$accounts->setPrivileges($target, $name, array_values(array_diff($direct, [$privilege])));
			return "Removed privilege {$privilege} from {$target} {$name}.";
		});
	}

	public function changeOwnPassword(PrivilegeHolder $caller, array $input): array {
		$this->allow($caller, self::PASSWORD, true);
		self::only($input, ['current', 'new', 'confirm']);
		$current = self::text($input, 'current', 1024, false, 'secret');
		$new = self::text($input, 'new', 1024, false, 'secret');
		if ($new !== self::text($input, 'confirm', 1024, true, 'secret')) {
			throw new InvalidField('confirm', 'The passwords do not match.');
		}
		if (($errors = $this->policy->errors($caller->name, $new)) !== []) {
			throw new InvalidField('new', implode(' ', $errors));
		}
		$hash = $this->hasher->hash($new);
		return $this->transact(function (AccountDocument $accounts, DOMDocument $document) use ($caller, $current, $hash, $new): string {
			$user = $accounts->user($caller->name);
			if ($user === null) {
				$this->refuse(new Refusal(409, 'Your account is not a local user, so its password cannot be changed here.'));
			}
			if (!$this->hasher->verify($current, $user['hash'])) {
				throw new InvalidField('current', 'The current password is incorrect.');
			}
			$accounts->saveUser($user['name'], ['name' => $user['name'], 'descr' => $user['descr'], 'expires' => $user['expires'],
				'disabled' => $user['disabled'], 'keys' => $user['keys'], 'hash' => $hash]);
			HaSyncPassword::remember($document, $user['name'], $new);
			return 'Your password was changed.';
		});
	}

	/**
	 * Physical-console authority, no caller: sets the password of the administrator with this UID, restores the account and
	 * its groups as the pinned rc.initial.password does and revokes every session key and API key of that user.
	 * Policy, hash, configuration and OS accounts follow the same rules and the same transaction as any password change.
	 * @return array{message:string,revision:string}
	 */
	public function resetAdministratorPassword(string $password, string $uid = '0'): array {
		$name = AdministratorAccount::name($this->store->document(), $uid);
		if (($errors = $this->policy->errors($name, $password)) !== []) {
			throw new InvalidField('new', implode(' ', $errors));
		}
		$hash = $this->hasher->hash($password);
		return $this->transact(function (AccountDocument $accounts, DOMDocument $document) use ($uid, $hash, $password): string {
			AdministratorAccount::ensure($document, $uid);
			$user = null;
			foreach ($accounts->users() as $candidate) {
				if ($candidate['uid'] === $uid) {
					$user = $candidate;
				}
			}
			if ($user === null) {
				throw new \RuntimeException('The administrator account could not be restored.');
			}
			$accounts->saveUser($user['name'], ['name' => $user['name'], 'descr' => $user['descr'], 'expires' => '',
				'disabled' => false, 'keys' => $user['keys'], 'hash' => $hash]);
			$accounts->revokeKeys($user['name']);
			HaSyncPassword::remember($document, $user['name'], $password);
			return 'The administrator password was set.';
		});
	}

	/**
	 * The Setup Guide finishes in one commit: the caller's settings changes together with an optional new password for the
	 * administrator (UID 0), under the same password rules, hash and OS accounts as any password change. Sessions and keys stay.
	 * The caller authorizes inside `$change`, which runs under the configuration lock.
	 * @param callable(DOMDocument):void $change
	 * @return array{message:string,revision:string}
	 */
	public function changeWithAdministratorPassword(?string $password, callable $change): array {
		$hash = null;
		if ($password !== null) {
			$name = AdministratorAccount::name($this->store->document());
			if (($errors = $this->policy->errors($name, $password)) !== []) {
				throw new InvalidField('password', implode(' ', $errors));
			}
			$hash = $this->hasher->hash($password);
		}
		return $this->transact(function (AccountDocument $accounts, DOMDocument $document) use ($change, $hash, $password): string {
			$change($document);
			if ($hash === null) {
				return 'The settings were saved.';
			}
			foreach ($accounts->users() as $user) {
				if ($user['uid'] === '0') {
					$accounts->saveUser($user['name'], ['name' => $user['name'], 'descr' => $user['descr'], 'expires' => $user['expires'],
						'disabled' => $user['disabled'], 'keys' => $user['keys'], 'hash' => $hash]);
					HaSyncPassword::remember($document, $user['name'], $password);
					return 'The settings and the administrator password were saved.';
				}
			}
			throw new \RuntimeException('The configuration has no administrator to receive the password.');
		});
	}

	/**
	 * Makes the OS accounts match the committed configuration without changing it (first boot applies an installer hash
	 * to the configuration, then calls this). Repeating it is harmless.
	 * @return list<string> warnings
	 */
	public function synchronizeAccounts(bool $prune = true): array {
		return $this->store->withLockedDocument(function (DOMDocument $document) use ($prune): array {
			[$plan, $refused] = $this->reconciliation($document, $prune);
			if (!$plan->empty()) {
				$this->os->apply($plan);
			}
			return [...$refused, ...$this->os->finalize($plan)];
		});
	}

	/**
	 * Replace the whole configuration (1.2 import, restore): the system accounts become exactly what the new one names, so a
	 * removed user loses SSH and console access and an old password stops working. A failed apply saves nothing.
	 * @param Closure(string, ConfigurationHistory): string $next the new configuration text from the current one
	 * @param ?Closure(): void $beforeCommit what must exist once the new configuration is in place
	 * @return list<string> warnings
	 * @throws AccountsNotApplied
	 */
	public function replaceConfiguration(Closure $next, ?Closure $beforeCommit = null): array {
		return $this->store->exchange(function (string $current, ConfigurationHistory $history, Closure $commit) use ($next, $beforeCommit): array {
			$xml = $next($current, $history);
			$document = ConfigurationDocument::parse($xml);
			try {
				[$plan, $refused] = $this->reconciliation($document);
				if ($refused !== []) {
					throw new RuntimeException(implode(' ', $refused));
				}
				$undo = $plan->empty() ? null : $this->os->apply($plan);
			} catch (RuntimeException $error) {
				throw new AccountsNotApplied('Nothing was changed. ' . $error->getMessage(), 0, $error);
			}
			try {
				if ($beforeCommit !== null) $beforeCommit();
				$commit($xml);
			} catch (Throwable $error) {
				if ($undo !== null) $undo();
				throw $error;
			}
			$warnings = $this->os->finalize($plan);
			$this->forgetSecondFactors($current, $document);
			if (!self::hasAdministrator($document, ($this->clock)())) {
				$warnings[] = 'No enabled administrator with a password is configured. Set one on the console (option 18).';
			}
			$warning = ($this->sshTwoFactor ?? SshTwoFactorService::standard())?->tryApply($document);
			if ($warning !== null) $warnings[] = $warning;
			return $warnings;
		});
	}

	/** Whether somebody can sign in with a password and has every page: without that a replaced configuration locks out. */
	public static function hasAdministrator(DOMDocument $document, int $now): bool {
		$accounts = new AccountDocument($document);
		$snapshot = $accounts->snapshot();
		foreach ($accounts->users() as $user) {
			$plain = ['name' => $user['name'], 'uid' => $user['uid'], 'scope' => $user['scope'], 'disabled' => $user['disabled'], 'priv' => $user['priv']];
			if (str_starts_with($user['hash'], '$') && !$user['disabled'] && !(new AccountExpiry())->expired($user['expires'], $now)
				&& ($user['uid'] === '0' || in_array(PrivilegeHolder::ALL_PAGES, $snapshot->userPrivileges($plain), true))) {
				return true;
			}
		}
		return false;
	}

	/**
	 * The plan from the accounts the system has to those the document names. UID 0 follows the document too (without a hash
	 * its password is switched off), unless the document has no administrator at all: then it is left alone for recovery.
	 * @return array{0:OsPlan,1:list<string>} the plan and why entries were left out of it
	 */
	private function reconciliation(DOMDocument $document, bool $prune = true): array {
		$recoverable = self::hasAdministrator($document, ($this->clock)());
		[$users, $groups] = $this->osMaps(new AccountDocument($document), $recoverable);
		$refused = [];
		foreach ($users as $uid => $user) {
			if (((string)$uid !== '0' && !AccountOs::managedUid((string)$uid)) || ($user->name !== 'root' && $this->os->foreign($user->name))) {
				$refused[] = "The user {$user->name} (ID {$uid}) collides with a system account.";
				unset($users[$uid]);
			}
		}
		foreach ($groups as $gid => $group) {
			if (!AccountOs::managedGid((string)$gid) || $this->os->foreign($group->name, true)) {
				$refused[] = "The group {$group->name} (ID {$gid}) collides with a system group.";
				unset($groups[$gid]);
			}
		}
		[$present, $presentGroups] = $prune ? $this->os->inventory() : [[], []];
		return [OsPlan::replacing($present, $users, $presentGroups, $groups, !isset($users['0'])), $refused];
	}

	/** Locks, used codes and pending secrets belong to an account, not to a name another one may get. */
	private function forgetSecondFactors(string $previous, DOMDocument $next): void {
		try {
			$before = (new TwoFactorAccounts(ConfigurationDocument::parse($previous)))->users();
		} catch (InvalidArgumentException) {
			return;
		}
		$state = new TwoFactorState($this->store->directory);
		foreach (array_diff($before, (new TwoFactorAccounts($next))->users()) as $name) $state->forget($name);
	}

	/**
	 * Run a change another owner makes to the document (the high availability receive of users and groups) inside the account
	 * transaction: the FreeBSD accounts follow the difference, users that disappeared included, and a failed OS apply saves nothing.
	 * @template T
	 * @param callable(DOMDocument):T $change
	 * @return T
	 */
	public function applyDocumentChange(callable $change): mixed {
		$outcome = null;
		$this->transact(static function (AccountDocument $accounts, DOMDocument $document) use ($change, &$outcome): string {
			$outcome = $change($document);
			return 'The accounts were synchronized.';
		});
		return $outcome;
	}

	// ---- the transaction ----

	/**
	 * @param callable(AccountDocument): string $work edits the document and returns the message
	 * @return array{message:string,revision:string}
	 */
	private function transact(callable $work): array {
		$undo = null;
		$plan = null;
		try {
			return $this->store->editDocument(function (DOMDocument $document) use ($work, &$undo, &$plan): array {
				$accounts = new AccountDocument($document);
				$before = $this->osMaps($accounts);
				$factors = new TwoFactorAccounts($document);
				$unrequired = array_keys(array_filter($factors->all(), static fn(array $user): bool => !$user['required']));
				$message = $work($accounts, $document);
				// A requirement a membership change just added applies to open sessions too: they sign in again and enrol.
				foreach ($unrequired as $name) {
					if ($factors->required((string)$name) && !$factors->enrolled((string)$name)) SessionKeys::removeOwned($document, (string)$name);
				}
				$after = $this->osMaps($accounts);
				$plan = OsPlan::between($before[0], $after[0], $before[1], $after[1]);
				if (!$plan->empty()) {
					$undo = $this->os->apply($plan);
				}
				return ['message' => $message, 'revision' => $accounts->revision()];
			}, function (DOMDocument $document, array $result) use (&$plan): array {
				$warnings = $plan === null ? [] : $this->os->finalize($plan);
				// A renamed, removed or regrouped account changes who SSH asks for a code.
				$warning = ($this->sshTwoFactor ?? SshTwoFactorService::standard())?->tryApply($document);
				if ($warning !== null) $warnings[] = $warning;
				return $result + ($warnings === [] ? [] : ['warnings' => $warnings]);
			});
		} catch (Throwable $error) {
			if ($undo !== null) {
				$undo();
			}
			throw $error;
		}
	}

	/**
	 * The OS accounts and groups the document describes. A user without a hash is not an OS account (as the pinned
	 * local_user_set() skipped it); so is an entry whose name or id the OS layer would refuse.
	 * @return array{0:array<string,OsUser>,1:array<string,OsGroup>}
	 */
	private function osMaps(AccountDocument $accounts, bool $lockAdministrator = false): array {
		$snapshot = $accounts->snapshot();
		$now = ($this->clock)();
		$users = [];
		$names = [];
		foreach ($accounts->users() as $user) {
			if ($lockAdministrator && $user['uid'] === '0' && $user['hash'] === '') $user['hash'] = '*';
			if ($user['hash'] === '' || preg_match('/\A(0|[1-9][0-9]{0,9})\z/', $user['uid']) !== 1
				|| preg_match('/\A[A-Za-z0-9._][A-Za-z0-9._-]{0,31}\z/', $user['name']) !== 1) {
				continue;
			}
			[$shell, $locked] = AccountOs::shellFor($snapshot->userPrivileges($this->plain($user)),
				$user['disabled'] || $this->expiry->expired($user['expires'], $now), $user['uid']);
			$users[$user['uid']] = new OsUser($user['name'], $user['uid'], AccountOs::comment($user['fullname'] ?? $user['descr']), $shell,
				AccountOs::homeFor($user['name'], $user['uid']), $locked, $user['hash'], $user['keys'], $user['keephistory']);
			$names[$user['uid']] = $user['name'];
		}
		$groups = [];
		foreach ($accounts->groups() as $group) {
			if (preg_match('/\A[1-9][0-9]{0,9}\z/', $group['gid']) !== 1 || preg_match('/\A[A-Za-z0-9._][A-Za-z0-9._-]{0,31}\z/', $group['name']) !== 1) {
				continue;
			}
			$members = [];
			foreach ($group['members'] as $uid) {
				if (isset($names[$uid])) {
					$members[] = $names[$uid];
				}
			}
			$groups[$group['gid']] = new OsGroup($group['name'], $group['gid'], $group['scope'] === 'remote', array_values(array_unique($members)));
		}
		return [$users, $groups];
	}

	// ---- helpers ----

	private function certs(): UserCertificates {
		return $this->userCertificates ?? UserCertificates::standard();
	}

	/** @return array{name:string,caref:string,keytype:string,keylen:int,ecname:string,digest:string,lifetime:int} */
	private function certificateRequest(array $input): array {
		$caref = self::text($input, 'certCaref', 13);
		if (preg_match('/\A[a-f0-9]{13}\z/', $caref) !== 1) {
			throw new InvalidField('certCaref', 'Choose a certificate authority.');
		}
		$lifetime = $input['certLifetime'] ?? UserCertificates::DEFAULT_DAYS;
		if (!is_int($lifetime)) {
			throw new InvalidField('certLifetime', 'Enter a lifetime in days.');
		}
		$keylen = self::text($input, 'certKeylen', 4, true);
		return ['name' => self::text($input, 'certName', 128), 'caref' => $caref, 'keytype' => self::text($input, 'certKeytype', 8, true) ?: 'RSA',
			'keylen' => $keylen === '' ? 2048 : (int)$keylen, 'ecname' => self::text($input, 'certEcname', 16, true) ?: 'prime256v1',
			'digest' => self::text($input, 'certDigest', 8, true) ?: 'sha256', 'lifetime' => $lifetime];
	}

	/** @param string|list<string> $grants any one of these (or superuser) opens the page */
	private function allow(PrivilegeHolder $caller, string|array $grants, bool $write = false): void {
		if ($write && in_array(self::READ_ONLY, $caller->privileges, true)) {
			throw new AccountRefused(new Refusal(403, 'Your account is not allowed to change the configuration.'));
		}
		if (!$caller->superuser() && array_intersect((array)$grants, $caller->privileges) === []) {
			throw new AccountRefused(new Refusal(403, 'Your account has no access to this page.'));
		}
	}

	private function writable(PrivilegeHolder $caller, string $grant): bool {
		try {
			$this->allow($caller, $grant, true);
			return true;
		} catch (AccountRefused) {
			return false;
		}
	}

	private function refuse(?Refusal $refusal): void {
		if ($refusal !== null) {
			throw new AccountRefused($refusal);
		}
	}

	/** @return array{name:string,uid:string,scope:string,disabled:bool,priv:list<string>} */
	private function plain(array $user): array {
		return ['name' => $user['name'], 'uid' => $user['uid'], 'scope' => $user['scope'], 'disabled' => $user['disabled'], 'priv' => $user['priv']];
	}

	/** @return list<string> */
	private function groupNames(AccountSnapshot $snapshot, string $uid): array {
		return array_values(array_diff($snapshot->groupsOf($uid), [AccountSnapshot::ALL_GROUP]));
	}

	private function groupRow(AccountDocument $accounts, array $group): array {
		$byUid = [];
		foreach ($accounts->users() as $user) {
			$byUid[$user['uid']] = $user['name'];
		}
		$members = $group['gid'] === AccountSnapshot::ALL_GID ? array_values($byUid)
			: array_values(array_filter(array_map(static fn(string $uid): ?string => $byUid[$uid] ?? null, $group['members'])));
		sort($members, SORT_NATURAL | SORT_FLAG_CASE);
		return ['name' => $group['name'], 'description' => $group['description'], 'scope' => $group['scope'], 'members' => $members,
			'privilegeCount' => count($group['priv'])];
	}

	private static function requireRevision(AccountDocument $accounts, string $revision): void {
		if (!hash_equals($accounts->revision(), $revision)) {
			throw new DomainException(self::STALE);
		}
	}

	private static function revision(array $input): string {
		if (!is_string($input['revision'] ?? null) || preg_match('/\A[0-9a-f]{64}\z/', $input['revision']) !== 1) {
			throw new InvalidField('revision', 'The revision is missing or invalid. Reload before saving.');
		}
		return $input['revision'];
	}

	private static function only(array $input, array $allowed): void {
		foreach (array_keys($input) as $key) {
			if (!in_array($key, $allowed, true)) {
				throw new InvalidField((string)$key, 'This field is not recognised.');
			}
		}
	}

	/** @param string $mode plain (no control characters), multiline (tabs and line breaks allowed) or secret (password: checked by PasswordPolicy) */
	private static function text(array $input, string $key, int $max, bool $optional = false, string $mode = 'plain'): string {
		$value = $input[$key] ?? ($optional ? '' : null);
		if (!is_string($value)) {
			throw new InvalidField($key, 'This field is required and must be text.');
		}
		if (strlen($value) > $max) {
			throw new InvalidField($key, 'This field is too long.');
		}
		$control = $mode === 'multiline' ? '/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/' : '/[\x00-\x1f\x7f]/';
		if ($mode !== 'secret' && (preg_match($control, $value) === 1 || preg_match('//u', $value) !== 1)) {
			throw new InvalidField($key, 'This field contains a control character or invalid text.');
		}
		return $value;
	}

	private static function flag(array $input, string $key): bool {
		$value = $input[$key] ?? false;
		if (!is_bool($value)) {
			throw new InvalidField($key, 'This setting must be on or off.');
		}
		return $value;
	}

	/** @return list<string> */
	private static function list(array $input, string $key, int $max): array {
		$value = $input[$key] ?? [];
		if (!is_array($value) || !array_is_list($value) || count($value) > $max) {
			throw new InvalidField($key, 'This field must be a list.');
		}
		foreach ($value as $item) {
			if (!is_string($item) || strlen($item) > 128 || preg_match('/[\x00-\x1f\x7f]/', $item) === 1) {
				throw new InvalidField($key, 'This list must contain plain names.');
			}
		}
		return $value;
	}

	/** @return non-empty-list<string> */
	private static function names(array $input, string $key): array {
		$names = array_values(array_unique(self::list($input, $key, self::BULK_LIMIT)));
		if ($names === []) {
			throw new InvalidField($key, 'Select at least one entry.');
		}
		return $names;
	}

	/** @return array{0:string,1:string} */
	private static function target(array $input): array {
		$target = self::text($input, 'target', 8);
		if (!in_array($target, ['user', 'group'], true)) {
			throw new InvalidField('target', 'The target must be a user or a group.');
		}
		return [$target, self::text($input, 'name', 64)];
	}
}
