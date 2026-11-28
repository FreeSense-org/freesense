<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\OpenVpn;

use Closure;
use DOMDocument;
use DOMXPath;
use FreeSense\Auth\Accounts\PasswordHasher;
use FreeSense\Auth\LocalPrivileges;
use FreeSense\Auth\PasswordSignIn;
use FreeSense\Auth\Servers\AuthServers;
use FreeSense\Auth\Servers\ExternalAuthenticator;
use FreeSense\Config\XmlFields;
use InvalidArgumentException;

/**
 * The user check of a "User Auth" OpenVPN server (the pinned openvpn.auth-user.php): the name must be a safe user name,
 * match the certificate common name when "Strict User-CN Matching" is on, and be accepted by one of the server's
 * authentication backends in their order (Local Database, RADIUS or LDAP servers of System > User Manager). The password
 * never reaches a log or a message.
 */
final readonly class UserAuthenticator {
	public const string NAME_PATTERN = '/\A[A-Za-z0-9_@+-][A-Za-z0-9._@+-]*\z/';

	/** @param ?Closure(string):void $log */
	public function __construct(private PasswordHasher $hasher, private AuthServers $servers, private ExternalAuthenticator $external,
		private ?Closure $log = null) {}

	public function authenticate(DOMDocument $document, OpenVpnEntry $server, string $username, string $password, string $commonName, int $now): bool {
		return $this->attributes($document, $server, $username, $password, $commonName, $now) !== null;
	}

	/**
	 * The check, returning the RADIUS reply attributes of the accepting backend ([] for the Local Database or LDAP), or null when
	 * refused. RADIUS also receives NAS-Port (the server port), NAS-Port-Type Virtual and Calling-Station-Id, as pinned.
	 * @return array{framed_ip?:string,framed_mask?:string,ciscoavpair?:list<string>}|null
	 */
	public function attributes(DOMDocument $document, OpenVpnEntry $server, string $username, string $password, string $commonName, int $now,
		string $callingStation = ''): ?array {
		if ($username === '' || strlen($username) > PasswordSignIn::MAX_USER) {
			$this->note('invalid user authentication environment');
			return null;
		}
		if (preg_match(self::NAME_PATTERN, $username) !== 1) {
			$this->note('User name contains characters that are not allowed, access denied.');
			return null;
		}
		if ($server->kind !== 'server' || !in_array($server->value('mode'), ['server_user', 'server_tls_user'], true) || $server->disabled()) {
			$this->note('The server does not authenticate users.');
			return null;
		}
		if ($server->value('mode') === 'server_tls_user' && $server->on('strictusercn') && strtolower($commonName) !== strtolower($username)) {
			$this->note('Username does not match certificate common name, access denied.');
			return null;
		}
		$modes = array_values(array_filter(explode(',', $server->value('authmode')), static fn(string $mode): bool => $mode !== ''));
		if ($modes === []) {
			$this->note('No authentication server has been selected to authenticate against.');
			return null;
		}
		if ($password === '' || strlen($password) > PasswordSignIn::MAX_PASSWORD) {
			$this->note('user could not authenticate.');
			return null;
		}
		foreach ($modes as $mode) {
			$attributes = $mode === AuthServers::LOCAL ? ($this->local($document, $username, $password, $now) ? [] : null)
				: $this->remote($document, $mode, $username, $password, ['port' => $server->value('local_port'), 'port_type' => '5', 'calling_station' => $callingStation]);
			if ($attributes !== null) {
				$this->note("user '{$username}' authenticated");
				return $attributes;
			}
		}
		$this->note("user '{$username}' could not authenticate.");
		return null;
	}

	private function local(DOMDocument $document, string $username, string $password, int $now): bool {
		$path = new DOMXPath($document);
		$users = $path->query('/*/system/user[name=' . DOMXPath::quote($username) . ']');
		$hash = PasswordSignIn::DUMMY_HASH;
		if ($users !== false && $users->length === 1) {
			try {
				$hash = XmlFields::optionalText($users->item(0), 'bcrypt-hash') ?? XmlFields::optionalText($users->item(0), 'sha512-hash') ?? $hash;
			} catch (InvalidArgumentException) {
			}
		}
		// The hash is always verified, so an unknown or disabled user costs the same time.
		$verified = $this->hasher->verify($password, $hash) && $hash !== PasswordSignIn::DUMMY_HASH;
		return $verified && LocalPrivileges::resolve($path, $username, $now) !== null;
	}

	/** @return array<string,mixed>|null */
	private function remote(DOMDocument $document, string $name, string $username, string $password, array $nas): ?array {
		$server = $this->servers->find($document, $name);
		if ($server === null) {
			return null;
		}
		if ($server->type() === 'radius') {
			return $this->external->radiusReply($document, $server, $username, $password, array_filter($nas, static fn(string $v): bool => $v !== ''))?->attributes;
		}
		return $this->external->authenticate($document, $server, $username, $password) !== null ? [] : null;
	}

	private function note(string $line): void {
		if ($this->log !== null) {
			($this->log)($line);
		}
	}
}
