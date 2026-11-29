<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\TwoFactor;

use Closure;
use DOMDocument;
use FreeSense\Auth\Accounts\AccountDocument;
use FreeSense\Auth\Accounts\AccountGuard;
use FreeSense\Auth\Accounts\AccountRefused;
use FreeSense\Auth\Accounts\AccountService;
use FreeSense\Auth\Accounts\PrivilegeHolder;
use FreeSense\Auth\Accounts\Refusal;
use FreeSense\Auth\SessionKeys;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\Ssh\SshdSettings;
use FreeSense\System\Ssh\SshTwoFactorPlan;
use FreeSense\System\Ssh\SshTwoFactorService;
use OutOfBoundsException;

/**
 * What an administrator does with other accounts' second factor (System > User Manager): reset, require, and the global
 * settings. It needs the User Manager privilege, and an account or group that holds more than the caller does is out of
 * reach (the AccountGuard rules). A user whose second factor is reset or newly required signs in again; the caller's own
 * session is left alone.
 */
final readonly class TwoFactorAdministration {
	private TwoFactor $factors;

	public function __construct(private ConfigurationStore $store, private ?SshTwoFactorService $ssh = null, private ?Closure $clock = null) {
		$this->factors = new TwoFactor($store->directory);
	}

	/** @return array{message:string,warnings?:list<string>} */
	public function reset(PrivilegeHolder $caller, DOMDocument $document, string $name): array {
		$this->allow($caller);
		$this->manage($caller, $document, 'user', $name);
		if (!$this->factors->disable($document, $name)) {
			throw new AccountRefused(new Refusal(409, "User $name has not set up two-factor authentication."));
		}
		$this->signOut($caller, $document, $name);
		return ['message' => "Two-factor authentication of user $name was reset."];
	}

	/** @return array{message:string} */
	public function mark(PrivilegeHolder $caller, DOMDocument $document, string $name, bool $required): array {
		$this->allow($caller);
		$this->manage($caller, $document, 'user', $name);
		if ($required) self::expressible($name);
		$accounts = new TwoFactorAccounts($document);
		$changed = $accounts->mark('user', $name, $required);
		if ($changed && $required && !$accounts->enrolled($name)) $this->signOut($caller, $document, $name);
		$warnings = $changed && $required ? self::shellWarnings($document, [$name]) : [];
		return ['message' => $required ? "Two-factor authentication is now required for user $name."
			: "Two-factor authentication is no longer required for user $name itself."] + ($warnings === [] ? [] : ['warnings' => $warnings]);
	}

	/**
	 * The global settings and who is required. Only marks that change are checked against the caller's reach.
	 * @param list<string> $users
	 * @param list<string> $groups
	 * @return array{message:string}
	 */
	public function save(PrivilegeHolder $caller, DOMDocument $document, TwoFactorSettings $settings, array $users, array $groups): array {
		$this->allow($caller);
		if ($settings != TwoFactorSettings::fromDocument($document) && !$caller->superuser()) {
			throw new AccountRefused(new Refusal(403, 'Only an administrator with all pages may change the global two-factor settings.'));
		}
		$accounts = new TwoFactorAccounts($document);
		$before = $accounts->all();
		foreach (['user' => [$users, $accounts->users()], 'group' => [$groups, $accounts->groups()]] as $target => [$wanted, $known]) {
			if (array_diff($wanted, $known) !== []) {
				throw new AccountRefused(new Refusal(409, 'A selected user or group no longer exists. Reload before saving.'));
			}
			foreach ($known as $name) {
				$required = in_array($name, $wanted, true);
				if ($accounts->marked($target, $name) === $required) continue;
				$this->manage($caller, $document, $target, $name);
				$accounts->mark($target, $name, $required);
			}
		}
		$settings->store($document);
		$added = [];
		foreach ($accounts->all() as $name => $now) {
			if (!$now['required'] || ($before[$name]['required'] ?? false)) continue;
			self::expressible((string)$name);
			if (!$now['enrolled']) {
				$this->signOut($caller, $document, (string)$name);
				$added[] = (string)$name;
			}
		}
		$warnings = self::shellWarnings($document, $added);
		return ['message' => 'The two-factor settings were saved.'] + ($warnings === [] ? [] : ['warnings' => $warnings]);
	}

	/** Apply to SSH after the change committed. @return list<string> warnings */
	public function applyShell(): array {
		$warning = ($this->ssh ?? SshTwoFactorService::standard())?->tryApply($this->store);
		return $warning === null ? [] : [$warning];
	}

	/** The settings page: settings, every account with its state, groups, the clock and the SSH side. */
	public function overview(PrivilegeHolder $caller, DOMDocument $document, ?bool $clockSynchronised): array {
		$this->allow($caller, false);
		$accounts = new TwoFactorAccounts($document);
		$directory = new AccountDocument($document);
		$guard = new AccountGuard($directory->snapshot());
		$users = [];
		foreach ($directory->users() as $user) {
			$name = $user['name'];
			$users[] = ['name' => $name, 'fullName' => $user['fullname'] ?? $user['descr'], 'disabled' => $user['disabled'],
				'enrolled' => $accounts->enrolled($name), 'marked' => $accounts->marked('user', $name), 'required' => $accounts->required($name),
				'requiredBy' => $accounts->requiringGroups($name), 'recoveryRemaining' => $accounts->recoveryRemaining($name),
				'canManage' => $guard->manageUserRefusal($caller, $name) === null];
		}
		usort($users, static fn(array $a, array $b): int => strcasecmp($a['name'], $b['name']));
		$groups = [];
		foreach ($directory->groups() as $group) {
			$groups[] = ['name' => $group['name'], 'scope' => $group['scope'], 'marked' => $accounts->marked('group', $group['name']),
				'canManage' => self::groupRefusal($guard, $caller, $group['name']) === null];
		}
		usort($groups, static fn(array $a, array $b): int => strcasecmp($a['name'], $b['name']));
		$settings = TwoFactorSettings::fromDocument($document);
		$ssh = $this->ssh ?? new SshTwoFactorService();
		$plan = $ssh->plan($document);
		return ['revision' => self::revision($document),
			'settings' => ['window' => $settings->window, 'recoveryCodes' => $settings->recoveryCodes, 'failures' => $settings->failures,
				'lockMinutes' => $settings->lockMinutes, 'sshAfterKey' => $settings->sshAfterKey],
			'users' => $users, 'groups' => $groups, 'clockSynchronised' => $clockSynchronised,
			'ssh' => ['enabled' => $plan->sshd->enabled, 'authentication' => $plan->sshd->authentication, 'moduleInstalled' => $ssh->moduleInstalled(),
				'applied' => $ssh->applied()],
			'canEdit' => $this->writable($caller), 'canEditSettings' => $this->writable($caller) && $caller->superuser()];
	}

	/** Changes with the settings, the accounts, their enrolment and their marks; not with recovery codes being used. */
	public static function revision(DOMDocument $document): string {
		$accounts = new TwoFactorAccounts($document);
		$state = [(array)TwoFactorSettings::fromDocument($document), $accounts->all(),
			array_map(static fn(string $name): array => [$name, $accounts->marked('group', $name)], $accounts->groups())];
		return hash('sha256', 'two-factor-v1' . json_encode($state, JSON_THROW_ON_ERROR));
	}

	private function writable(PrivilegeHolder $caller): bool {
		try {
			$this->allow($caller);
			return true;
		} catch (AccountRefused) {
			return false;
		}
	}

	private function allow(PrivilegeHolder $caller, bool $write = true): void {
		if ($write && in_array(AccountService::READ_ONLY, $caller->privileges, true)) {
			throw new AccountRefused(new Refusal(403, 'Your account is not allowed to change the configuration.'));
		}
		if (!$caller->superuser() && !in_array(AccountService::USERS, $caller->privileges, true)) {
			throw new AccountRefused(new Refusal(403, 'Your account has no access to this page.'));
		}
	}

	private function manage(PrivilegeHolder $caller, DOMDocument $document, string $target, string $name): void {
		$guard = new AccountGuard((new AccountDocument($document))->snapshot());
		$refusal = $target === 'user' ? $guard->manageUserRefusal($caller, $name) : self::groupRefusal($guard, $caller, $name);
		if ($refusal !== null) throw new AccountRefused($refusal);
	}

	/** A group requirement lands on its members, so they count as much as what the group grants. */
	private static function groupRefusal(AccountGuard $guard, PrivilegeHolder $caller, string $name): ?Refusal {
		return $guard->manageGroupRefusal($caller, $name) ?? $guard->membersRefusal($caller, $name);
	}

	private static function expressible(string $name): void {
		if (!SshTwoFactorPlan::expressible($name)) {
			throw new AccountRefused(new Refusal(409, "Two-factor authentication cannot be required for user $name: SSH cannot express this name. Rename the account."));
		}
	}

	/**
	 * An administrator who has not set it up yet loses SSH password sign-in: that is said, never left to be discovered.
	 * @param list<string> $added accounts that are newly required and not enrolled
	 * @return list<string>
	 */
	private static function shellWarnings(DOMDocument $document, array $added): array {
		$plan = SshTwoFactorPlan::fromDocument($document, true);
		if (!$plan->sshd->enabled || $plan->sshd->authentication === SshdSettings::KEY_ONLY) return [];
		$snapshot = (new AccountDocument($document))->snapshot();
		$administrators = array_values(array_filter($added, static function (string $name) use ($snapshot): bool {
			return $snapshot->holder($name)?->superuser() === true;
		}));
		return $administrators === [] ? [] : ['SSH password sign-in is off for ' . implode(', ', $administrators)
			. ' until two-factor authentication is set up by signing in to the WebUI. Console key T lifts the requirement.'];
	}

	private function signOut(PrivilegeHolder $caller, DOMDocument $document, string $name): void {
		if ($name !== $caller->name) SessionKeys::removeOwned($document, $name);
	}
}
