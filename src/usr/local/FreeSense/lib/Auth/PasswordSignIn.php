<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth;

use Closure;
use DOMDocument;
use DOMXPath;
use FreeSense\Auth\Accounts\PasswordHasher;
use FreeSense\Auth\Servers\AuthServer;
use FreeSense\Auth\Servers\AuthServers;
use FreeSense\Auth\Servers\ExternalAuthenticator;
use FreeSense\Auth\Servers\RadiusChallenges;
use FreeSense\Auth\Servers\WebGuiAuthSettings;
use FreeSense\Auth\TwoFactor\TwoFactor;
use FreeSense\Auth\TwoFactor\TwoFactorAccounts;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\XmlFields;
use InvalidArgumentException;

/**
 * Exchange a local user's password for a session key. Every credential failure (unknown user, wrong password,
 * disabled or expired account) gives the same answer, and an unknown user costs one password verification against
 * a fixed dummy hash. The password is never logged, stored or returned. Failures are throttled per client address.
 *
 * When User Manager > Settings selects an LDAP or RADIUS server, that server is asked first and the Local Database is the fallback,
 * as in the pinned sign-in. For a name with a local account the server's answer counts only for an enabled, unprivileged account
 * (privileged local accounts sign in with their local password). A name without any local account signs in as a directory-only
 * user when the server accepts it and at least one reported group is a remote group with privileges; its session carries those
 * groups and no local grant. The groups the server reports are kept on the session so the matching remote groups grant their privileges.
 *
 * Two-factor authentication applies to the local account whichever side verified the password: an enrolled user also sends
 * the code, and a user who must enrol does it here, before any session exists (the first answer carries the secret, the
 * submission with its first code activates it). A session is only minted after both factors.
 */
final readonly class PasswordSignIn {
	/** bcrypt, cost 12, of a random string nobody knows. Verified against when the user or its hash does not exist. */
	public const string DUMMY_HASH = '$2y$12$pR8JLyawxLktWVY9vxF0gekLtwzZhpPcz3sv73Ym4yyiYJidLn1Ja';
	public const int MAX_USER = 64;
	public const int MAX_PASSWORD = 1024;
	public const int MAX_CODE = 32;

	private TwoFactor $factors;

	/** @param ?Closure(string):void $log receives one log line that never names a user or a password */
	public function __construct(private ConfigurationStore $store, private PasswordHasher $hasher, private LoginThrottle $throttle,
		private SessionKeys $sessions, private ?Closure $log = null, private ?ExternalAuthenticator $external = null,
		private ?AuthServers $servers = null, ?TwoFactor $factors = null, private ?Closure $shell = null, private ?RadiusChallenges $challenges = null) {
		$this->factors = $factors ?? new TwoFactor($store->directory);
	}

	/**
	 * A session key; with `recoveryCodes` when this call completed a required enrolment. A user who must enrol and sends
	 * no code receives `enrolment` (secret and otpauth URI) instead of a session.
	 * @return array{token:string,id:string,expires:int,idle:int,recoveryCodes?:list<string>,recoveryLeft?:int}|array{enrolment:array{secret:string,uri:string}}
	 */
	public function login(string $username, string $password, string $client, int $now, string $code = ''): array {
		if ($this->throttle->blockedFor($client, $now) > 0) throw SignInRefused::blocked();
		$document = $this->store->document();
		// A code that answers a RADIUS Access-Challenge for this client and user is that answer, not a two-factor code.
		$server = $this->selectedServer($document);
		$state = $code !== '' && $server?->type() === 'radius' ? $this->challenges?->take($client, $username, $server, $now) : null;
		[$verified, $hash, $groups, $external] = $this->password($document, $username, $state === null ? $password : $code, $now, $client, $state);
		if ($state !== null) $code = '';
		$viaServer = $groups !== null;
		$refusal = $code === '' ? SignInRefused::invalid() : SignInRefused::invalidWithCode();
		if (!$verified) {
			$this->refused($client, $now);
			throw $refusal;
		}
		// LocalPrivileges refuses directory-only users whose groups require a local enrollment.
		$accounts = new TwoFactorAccounts($document);
		$enrolled = !$external && $accounts->enrolled($username);
		$enrol = !$external && !$enrolled && $accounts->required($username, $groups ?? []);
		// Neither answer counts as a success: the failure counter is only cleared after both factors.
		if ($enrolled && $code === '') throw SignInRefused::secondFactor();
		if ($enrol && $code === '') return ['enrolment' => $this->factors->begin($document, $username, $now, true)];
		try {
			$session = $this->store->editDocument(function (DOMDocument $doc) use ($username, $hash, $now, $viaServer, $groups, $code, $enrol, $enrolled, $refusal, $external, $server): array {
				// The account may have changed since the password was checked.
				[$current, $present] = $this->storedHash($doc, $username);
				if ($viaServer && $this->selectedServer($doc)?->values !== $server?->values) throw $refusal;
				if ($external) {
					if ($present || LocalPrivileges::external(new DOMXPath($doc), $username, $groups ?? []) === null) throw $refusal;
				} elseif (($viaServer && !$this->allowsDirectoryPassword($doc, $username, $now)) || !$present || (!$viaServer && !hash_equals($hash, $current)) || LocalPrivileges::resolve(new DOMXPath($doc), $username, $now) === null) {
					throw $refusal;
				}
				$accounts = new TwoFactorAccounts($doc);
				if (!$external && $accounts->enrolled($username) !== $enrolled) throw $refusal;
				// A requirement set while the password was being checked: the next attempt enrols.
				if (!$external && !$enrolled && $accounts->required($username, $groups ?? []) !== $enrol) throw $refusal;
				$extra = [];
				if ($enrolled) {
					$method = $this->factors->verify($doc, $username, $code, $now);
					if ($method === null) throw $refusal;
					if ($method === 'recovery') $extra['recoveryLeft'] = $accounts->recoveryRemaining($username);
				} elseif ($enrol) {
					$codes = $this->factors->confirm($doc, $username, $code, $now);
					if ($codes === null) throw $refusal;
					$extra['recoveryCodes'] = $codes;
				}
				$session = $this->sessions->mint($doc, $username, $now, $groups ?? [], $external, $viaServer);
				// No "REST API access" is needed to sign in; the session reaches what the account's page privileges give.
				if (ApiIdentity::authenticate($doc, 'Bearer ' . $session['token'], $now) === null) throw $refusal;
				return $session + $extra;
			});
		} catch (SignInRefused $refused) {
			if ($refused->reason === SignInRefused::INVALID) $this->refused($client, $now);
			throw $refused;
		}
		$this->throttle->success($client, $now);
		if (isset($session['recoveryCodes']) && $this->shell !== null) ($this->shell)($this->store->document());
		return $session;
	}

	/**
	 * Check an account's password as sign-in does (server first, local fallback), for an action that asks for it again.
	 * A wrong one counts against the client like a failed sign-in.
	 */
	public function confirmPassword(string $username, string $password, string $client, int $now): bool {
		if ($this->throttle->blockedFor($client, $now) > 0) throw SignInRefused::blocked();
		[$verified] = $this->password($this->store->document(), $username, $password, $now);
		if (!$verified) $this->refused($client, $now);
		return $verified;
	}

	/** Count a wrong credential against the client and write the lines login protection reads. */
	public function refused(string $client, int $now): void {
		$blocked = $this->throttle->failure($client, $now);
		$address = LoginThrottle::normalize($client);
		// sshguard blocks the address at the firewall only for 1.2's whole line, script prefix included; it rejects '-' as a user.
		$this->note(self::guardLine($address));
		if ($blocked > 0) $this->note("webConfigurator: Sign-in blocked for $blocked seconds after repeated failures from: " . $address);
	}

	/** The line sshguard counts. Login protection depends on the exact text. */
	public static function guardLine(string $address): string {
		return "/index.php: webConfigurator authentication error for user 'unknown' from: " . $address;
	}

	/**
	 * @return array{bool,string,?list<string>,bool} verified, the stored hash, the groups when a server accepted the password, and
	 *         whether the user is directory-only (no local account)
	 */
	private function password(DOMDocument $document, string $username, string $password, int $now, string $client = '', ?string $state = null): array {
		[$hash, $known] = $this->storedHash($document, $username);
		if (!$known && !$this->localName($document, $username)) {
			// No local account of this name at all: a directory-only user, if the selected server accepts the name.
			$groups = $this->directoryGroups($document, $username, $password, $now, $client, $state);
			if ($groups !== null) return [true, $hash, $groups, true];
		}
		$groups = $known ? $this->serverGroups($document, $username, $password, $now, $client, $state) : null;
		// An answer to a challenge is not a password for the Local Database.
		$verified = $groups !== null || ($state === null && $this->hasher->verify($password, $hash) && $known);
		return [$verified && $known && LocalPrivileges::resolve(new DOMXPath($document), $username, $now) !== null, $hash, $groups, false];
	}

	/** Whether any local user (even one without a password, disabled or expired) carries this name. */
	private function localName(DOMDocument $document, string $username): bool {
		return $username === '' || (new DOMXPath($document))->evaluate('count(/freesense/system/user[name=' . DOMXPath::quote($username) . '])') !== 0.0;
	}

	/**
	 * The remote groups of a user that has no local account, when the selected server accepts the password and those groups give
	 * at least one privilege. Null otherwise.
	 * @return list<string>|null
	 */
	private function directoryGroups(DOMDocument $document, string $username, string $password, int $now, string $client, ?string $state): ?array {
		$groups = $this->queryServer($document, $username, $password, $now, $client, $state);
		if ($groups === null) return null;
		return LocalPrivileges::external(new DOMXPath($document), $username, $groups) === null ? null : $groups;
	}

	/**
	 * The groups an external server reports for a user that it accepts, or null when no server is selected, it refuses, or the
	 * name belongs to a privileged local account.
	 * @return list<string>|null
	 */
	private function serverGroups(DOMDocument $document, string $username, string $password, int $now, string $client, ?string $state): ?array {
		if ($this->selectedServer($document) === null) return null;
		if (!$this->allowsDirectoryPassword($document, $username, $now)) {
			$this->note('webConfigurator: A directory login may not use the name of a privileged local account');
			return null;
		}
		return $this->queryServer($document, $username, $password, $now, $client, $state);
	}

	private function allowsDirectoryPassword(DOMDocument $document, string $username, int $now): bool {
		$owner = LocalPrivileges::resolve(new DOMXPath($document), $username, $now);
		return $owner?->allowsDirectoryPassword() ?? false;
	}

	private function selectedServer(DOMDocument $document): ?AuthServer {
		$mode = WebGuiAuthSettings::read($document)->authmode;
		return $mode === AuthServers::LOCAL ? null : $this->servers?->find($document, $mode);
	}

	/** @return list<string>|null the groups the selected server reports for an accepted password; null when none is selected or it refuses */
	private function queryServer(DOMDocument $document, string $username, string $password, int $now, string $client = '', ?string $state = null): ?array {
		if ($this->external === null || $this->servers === null || $password === '' || strlen($username) > self::MAX_USER || strlen($password) > self::MAX_PASSWORD) {
			return null;
		}
		$server = $this->selectedServer($document);
		if ($server === null) return null;
		// Only a sign-in from a browser can answer a challenge (it has a client address); other callers treat a challenge as a refusal.
		$challenged = $client === '' || $this->challenges === null ? null : function (string $newState, string $prompt) use ($client, $username, $server, $now): never {
			$this->challenges->put($client, $username, $server, $newState, $now);
			throw SignInRefused::challenge($prompt);
		};
		return $this->external->authenticate($document, $server, $username, $password, WebGuiAuthSettings::read($document)->refreshSeconds, $now, $challenged, $state);
	}

	/** Revoke the session key of the request. A key of another kind is not touched. */
	public function logout(string $header): bool {
		return $this->store->editDocument(fn(DOMDocument $doc): bool => $this->sessions->revoke($doc, $header) !== null);
	}

	/** @return array{string,bool} the stored hash and whether the user exists with one; else the dummy hash */
	private function storedHash(DOMDocument $document, string $username): array {
		if ($username === '' || strlen($username) > self::MAX_USER) return [self::DUMMY_HASH, false];
		$users = (new DOMXPath($document))->query('/freesense/system/user[name=' . DOMXPath::quote($username) . ']');
		if ($users->length !== 1) return [self::DUMMY_HASH, false];
		try {
			$hash = XmlFields::optionalText($users->item(0), 'bcrypt-hash') ?? XmlFields::optionalText($users->item(0), 'sha512-hash') ?? '';
		} catch (InvalidArgumentException) {
			$hash = '';
		}
		return $hash === '' ? [self::DUMMY_HASH, false] : [$hash, true];
	}

	private function note(string $line): void {
		if ($this->log !== null) ($this->log)($line);
	}
}
