<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Accounts;

use Closure;
use DOMDocument;
use DOMXPath;
use FreeSense\Auth\Accounts\AccountRefused;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Auth\ApiPermission;
use FreeSense\Auth\PasswordSignIn;
use FreeSense\Auth\SignInRefused;
use FreeSense\Auth\TwoFactor\ClockStatus;
use FreeSense\Auth\TwoFactor\TwoFactor;
use FreeSense\Auth\TwoFactor\TwoFactorAccounts;
use FreeSense\Auth\TwoFactor\TwoFactorAdministration;
use FreeSense\Auth\TwoFactor\TwoFactorSettings;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SignInRoutes;
use FreeSense\Http\SystemCommand;
use FreeSense\System\Ssh\SshTwoFactorPlan;
use FreeSense\System\Ssh\SshTwoFactorService;

/**
 * The two-factor commands. The self-service ones (Account > Security) take a browser session of a local account only and
 * live under /api/v1/session/, which the plain HTTP API port refuses before reading anything. Enrolling, turning it off
 * and new recovery codes ask for the password again; the last two also for a code. The administrator ones live under
 * User Manager and take no credential of the other account.
 */
enum TwoFactorForm: string implements SystemCommand {
	case Begin = 'beginTwoFactor';
	case Confirm = 'confirmTwoFactor';
	case Disable = 'disableTwoFactor';
	case Recovery = 'renewTwoFactorRecovery';
	case Reset = 'resetUserTwoFactor';
	case Mark = 'requireUserTwoFactor';
	case Settings = 'saveTwoFactorSettings';

	public const string SELF = '/api/v1/session/two-factor';
	public const string ADMIN = '/api/v1/system/user-manager/two-factor';

	public function path(): string {
		return match ($this) {
			self::Begin => self::SELF . '/begin', self::Confirm => self::SELF . '/confirm', self::Disable => self::SELF . '/disable',
			self::Recovery => self::SELF . '/recovery-codes', self::Reset => self::ADMIN . '/reset', self::Mark => self::ADMIN . '/require',
			self::Settings => self::ADMIN . '/save',
		};
	}

	public function permission(): ApiPermission {
		return match ($this) {
			self::Begin, self::Confirm, self::Disable, self::Recovery => ApiPermission::OwnTwoFactor,
			self::Reset, self::Mark, self::Settings => ApiPermission::EditUserManager,
		};
	}

	public function schema(?DOMDocument $document = null): array {
		$password = ['type' => 'string', 'required' => true, 'label' => 'Password', 'minBytes' => 1,
			'maxBytes' => PasswordSignIn::MAX_PASSWORD, 'sensitive' => true];
		$code = ['type' => 'string', 'required' => true, 'label' => 'Verification code', 'minBytes' => 1,
			'maxBytes' => PasswordSignIn::MAX_CODE, 'sensitive' => true];
		$user = ['type' => 'string', 'required' => true, 'label' => 'Username', 'minBytes' => 1, 'maxBytes' => 32, 'format' => 'accountName'];
		$number = static function (string $name, string $label): array {
			[, , $low, $high] = TwoFactorSettings::NUMBERS[$name];
			return ['type' => 'integer', 'required' => true, 'label' => $label, 'min' => $low, 'max' => $high];
		};
		$names = static fn(string $label, string $format): array => ['type' => 'list', 'required' => true, 'label' => $label,
			'minItems' => 0, 'maxItems' => 512, 'unique' => true, 'items' => ['type' => 'string', 'minBytes' => 1, 'maxBytes' => 64, 'format' => $format]];
		$fields = match ($this) {
			self::Begin => ['password' => $password],
			self::Confirm => ['code' => $code],
			self::Disable, self::Recovery => ['password' => $password, 'code' => $code],
			self::Reset => ['name' => $user],
			self::Mark => ['name' => $user, 'required' => ['type' => 'boolean', 'required' => true, 'label' => 'Required']],
			self::Settings => ['revision' => ['type' => 'revision', 'required' => true],
				'users' => $names('Required users', 'accountName'), 'groups' => $names('Required groups', 'accountGroupName'),
				'sshAfterKey' => ['type' => 'boolean', 'required' => true, 'label' => 'Code after SSH key'],
				'window' => $number('window', 'Clock tolerance'), 'recoveryCodes' => $number('recoveryCodes', 'Recovery codes'),
				'failures' => $number('failures', 'Wrong codes before lock'), 'lockMinutes' => $number('lockMinutes', 'Lock duration')],
		};
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		return $schema + ['maxRequestBytes' => FormInput::limits($schema)[0]];
	}

	/**
	 * @param ?PasswordSignIn $signIn confirms the password (null: the appliance's)
	 * @param ?Closure():?bool $clock whether the clock is synchronised
	 */
	public function execute(ConfigurationStore $store, array $values, callable $authorize, string $client = '', ?PasswordSignIn $signIn = null,
		?SshTwoFactorService $ssh = null, ?Closure $clock = null, ?int $now = null): array {
		$identity = $authorize($store->document());
		if (!$identity instanceof ApiIdentity) throw new FormError(403, 'forbidden', 'Access changed. Sign in again.');
		return match ($this) {
			self::Begin, self::Confirm, self::Disable, self::Recovery => $this->own($store, $values, $identity, $authorize, $client,
				$signIn, $ssh, $clock, $now ?? time()),
			default => $this->administer($store, $values, $authorize, $ssh),
		};
	}

	private function own(ConfigurationStore $store, array $values, ApiIdentity $identity, callable $authorize, string $client,
		?PasswordSignIn $signIn, ?SshTwoFactorService $ssh, ?Closure $clock, int $now): array {
		if (!$identity->session || !$identity->localAccount) {
			throw new FormError(403, 'session_required', 'Sign in to the WebUI with your own local account to change two-factor authentication.');
		}
		$user = $identity->username;
		$factors = new TwoFactor($store->directory);
		$signIn ??= SignInRoutes::passwordSignIn($store);
		try {
			if ($this !== self::Confirm && !$signIn->confirmPassword($user, $values['password'], $client, $now)) {
				throw new FormError(422, 'invalid_fields', 'Check the highlighted fields.', ['password' => 'The password is incorrect.']);
			}
		} catch (SignInRefused $refused) {
			throw new FormError(403, $refused->reason, $refused->getMessage());
		}
		if ($this === self::Begin) {
			if (!SshTwoFactorPlan::expressible($user)) {
				throw new FormError(409, 'name_not_supported', 'SSH cannot express this account name, so it cannot use two-factor authentication. Rename the account.');
			}
			$document = $store->document();
			if ((new TwoFactorAccounts($document))->enrolled($user)) {
				throw new FormError(409, 'already_enabled', 'Two-factor authentication is already on. Turn it off to set it up again.');
			}
			return $factors->begin($document, $user, $now) + ['clockSynchronised' => ($clock ?? (new ClockStatus())->synchronised(...))()];
		}
		$result = $store->editDocument(function (DOMDocument $document) use ($authorize, $values, $factors, $user, $client, $signIn, $now): array {
			$authorize($document);
			$accounts = new TwoFactorAccounts($document);
			if ($this === self::Confirm) {
				$codes = $accounts->enrolled($user) ? null : $factors->confirm($document, $user, $values['code'], $now);
				if ($codes === null) throw $this->wrongCode($signIn, $client, $now);
				return ['message' => 'Two-factor authentication is on.', 'recoveryCodes' => $codes];
			}
			if ($this === self::Disable && $accounts->required($user)) {
				throw new FormError(409, 'required', 'Your administrator requires two-factor authentication for this account.');
			}
			if (!$accounts->enrolled($user) || $factors->verify($document, $user, $values['code'], $now) === null) {
				throw $this->wrongCode($signIn, $client, $now);
			}
			if ($this === self::Recovery) {
				return ['message' => 'The new recovery codes replace the old ones.', 'recoveryCodes' => $factors->regenerate($document, $user)];
			}
			$factors->disable($document, $user);
			return ['message' => 'Two-factor authentication is off.'];
		});
		if ($this !== self::Recovery) {
			$warning = ($ssh ?? SshTwoFactorService::standard())?->tryApply($store);
			if ($warning !== null) $result['warnings'] = [$warning];
		}
		return $result;
	}

	private function wrongCode(PasswordSignIn $signIn, string $client, int $now): FormError {
		$signIn->refused($client, $now);
		return new FormError(422, 'invalid_fields', 'Check the highlighted fields.', ['code' => 'The code was not accepted.']);
	}

	private function administer(ConfigurationStore $store, array $values, callable $authorize, ?SshTwoFactorService $ssh): array {
		$administration = new TwoFactorAdministration($store, $ssh);
		try {
			$result = $store->editDocument(function (DOMDocument $document) use ($values, $authorize, $administration): array {
				$caller = AccountsView::holder($document, $authorize($document));
				if ($this === self::Reset) return $administration->reset($caller, $document, $values['name']);
				if ($this === self::Mark) return $administration->mark($caller, $document, $values['name'], $values['required']);
				if (!hash_equals(TwoFactorAdministration::revision($document), $values['revision'])) {
					throw new FormError(409, 'revision_conflict', 'The two-factor settings changed. Reload before saving.');
				}
				$settings = new TwoFactorSettings($values['window'], $values['recoveryCodes'], $values['failures'], $values['lockMinutes'], $values['sshAfterKey']);
				return $administration->save($caller, $document, $settings, $values['users'], $values['groups']);
			});
		} catch (AccountRefused $refused) {
			throw new FormError($refused->status() === 403 ? 403 : 409, $refused->status() === 403 ? 'privilege_escalation' : 'account_protected', $refused->getMessage());
		}
		$warnings = $administration->applyShell();
		$warnings = [...($result['warnings'] ?? []), ...$warnings];
		return ($warnings === [] ? [] : ['warnings' => $warnings]) + $result;
	}

}
