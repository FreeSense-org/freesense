<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth;

use Closure;
use DOMDocument;
use DOMXPath;
use FreeSense\Auth\Accounts\PasswordHasher;
use FreeSense\Auth\Servers\AuthServers;
use FreeSense\Auth\Servers\ExternalAuthenticator;
use FreeSense\Auth\Servers\WebGuiAuthSettings;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\XmlFields;
use InvalidArgumentException;

/**
 * Exchange a local user's password for a session key. Every credential failure (unknown user, wrong password,
 * disabled or expired account) gives the same answer, and an unknown user costs one password verification against
 * a fixed dummy hash. The password is never logged, stored or returned. Failures are throttled per client address.
 *
 * When User Manager > Settings selects an LDAP or RADIUS server, that server is asked first and the Local Database is the fallback,
 * as in the pinned sign-in. A server's answer only counts for a name that has an enabled local account (a session belongs to a local
 * user), and never for a privileged local account: those sign in with their local password. The groups the server reports are
 * kept on the session so the matching remote groups grant their privileges.
 */
final readonly class PasswordSignIn {
	/** bcrypt, cost 12, of a random string nobody knows. Verified against when the user or its hash does not exist. */
	public const string DUMMY_HASH = '$2y$12$pR8JLyawxLktWVY9vxF0gekLtwzZhpPcz3sv73Ym4yyiYJidLn1Ja';
	public const int MAX_USER = 64;
	public const int MAX_PASSWORD = 1024;

	/** @param ?Closure(string):void $log receives one log line that never names a user or a password */
	public function __construct(private ConfigurationStore $store, private PasswordHasher $hasher, private LoginThrottle $throttle,
		private SessionKeys $sessions, private ?Closure $log = null, private ?ExternalAuthenticator $external = null,
		private ?AuthServers $servers = null) {}

	/** @return array{token:string,id:string,expires:int,idle:int} */
	public function login(string $username, string $password, string $client, int $now): array {
		if ($this->throttle->blockedFor($client, $now) > 0) throw SignInRefused::blocked();
		$document = $this->store->document();
		[$hash, $known] = $this->storedHash($document, $username);
		$groups = $known ? $this->serverGroups($document, $username, $password, $now) : null;
		$viaServer = $groups !== null;
		$verified = $viaServer || ($this->hasher->verify($password, $hash) && $known);
		$owner = $known ? LocalPrivileges::resolve(new DOMXPath($document), $username, $now) : null;
		if (!$verified || $owner === null) {
			$blocked = $this->throttle->failure($client, $now);
			$address = LoginThrottle::normalize($client);
			// sshguard blocks the address at the firewall only for 1.2's whole line, script prefix included; it rejects '-' as a user.
			$this->note("/index.php: webConfigurator authentication error for user 'unknown' from: " . $address);
			if ($blocked > 0) $this->note("webConfigurator: Sign-in blocked for $blocked seconds after repeated failures from: " . $address);
			throw SignInRefused::invalid();
		}
		try {
			$session = $this->store->editDocument(function (DOMDocument $doc) use ($username, $hash, $now, $viaServer, $groups): array {
				// The account may have changed since the password was checked.
				[$current, $present] = $this->storedHash($doc, $username);
				if (!$present || (!$viaServer && !hash_equals($hash, $current)) || LocalPrivileges::resolve(new DOMXPath($doc), $username, $now) === null) {
					throw SignInRefused::invalid();
				}
				$session = $this->sessions->mint($doc, $username, $now, $groups ?? []);
				$identity = ApiIdentity::authenticate($doc, 'Bearer ' . $session['token'], $now);
				if ($identity === null || !$identity->mayUseApi()) throw SignInRefused::noAccess();
				return $session;
			});
		} catch (SignInRefused $refused) {
			if ($refused->reason === SignInRefused::INVALID) $this->throttle->failure($client, $now);
			throw $refused;
		}
		$this->throttle->success($client, $now);
		return $session;
	}

	/**
	 * The groups an external server reports for a user that it accepts, or null when no server is selected, it refuses, or the
	 * name belongs to a privileged local account.
	 * @return list<string>|null
	 */
	private function serverGroups(DOMDocument $document, string $username, string $password, int $now): ?array {
		if ($this->external === null || $this->servers === null || $password === '' || strlen($username) > self::MAX_USER || strlen($password) > self::MAX_PASSWORD) {
			return null;
		}
		$mode = WebGuiAuthSettings::read($document)->authmode;
		$server = $mode === AuthServers::LOCAL ? null : $this->servers->find($document, $mode);
		if ($server === null) return null;
		$groups = $this->external->authenticate($document, $server, $username, $password, WebGuiAuthSettings::read($document)->refreshSeconds, $now);
		if ($groups === null) return null;
		$owner = LocalPrivileges::resolve(new DOMXPath($document), $username, $now);
		if ($owner === null || in_array(LocalPrivileges::ADMINISTRATOR, $owner->grants, true) || in_array('page-all', $owner->grants, true)) {
			$this->note('webConfigurator: A directory login may not use the name of a privileged local account');
			return null;
		}
		return $groups;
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
