<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Servers;

/**
 * The directory side of an authentication server, behind an injectable transport. It finds the user entry under the configured
 * containers (optionally narrowed by the extended query), proves the password with a bind as that entry, and reads the user's
 * groups the way the pinned page describes (the member attribute of the user, or RFC 2307 group objects). An empty password is
 * never sent: a simple bind with no password is an anonymous bind and would let anyone in.
 *
 * Server options: "UTF8 Encode" (`ldap_utf8`) sends the user name, password and bind credentials only when they are valid UTF-8
 * (the pinned conversion replaced broken bytes, which could turn two different passwords into the same one; 2.0 refuses them).
 * "Allow unauthenticated bind" (`ldap_allow_unauthenticated`) lets the search account bind with its DN and an empty password
 * (an RFC 4513 unauthenticated bind some directories require); without it a DN without a password binds anonymously as pinned.
 * A user is never signed in with an empty password, whatever the option says (the pinned acceptance was a security hole).
 */
final readonly class LdapClient {
	public const int MAX_USER = 256;
	public const int MAX_PASSWORD = 1024;
	public const int MAX_CONTAINERS_LISTED = 200;

	public function __construct(private LdapTransport $transport) {}

	/** RFC 4515 escaping of a value placed inside a search filter. */
	public static function escape(string $value): string {
		return strtr($value, ['\\' => '\\5c', '*' => '\\2a', '(' => '\\28', ')' => '\\29', "\0" => '\\00']);
	}

	/** The name searched for: the part before `@` unless the server keeps it, and the part after a domain backslash. */
	public static function normalizeUser(AuthServer $server, string $username): string {
		if (!$server->flag('ldap_nostrip_at') && str_contains($username, '@')) $username = explode('@', $username, 2)[0];
		if (str_contains($username, '\\')) $username = substr($username, strrpos($username, '\\') + 1);
		return $username;
	}

	/** The search bases: each configured container under the base DN, or as given when it already has a `dc=` part. @return list<string> */
	public static function containerBases(AuthServer $server): array {
		$bases = [];
		$basedn = trim($server->text('ldap_basedn'));
		foreach (explode(';', $server->text('ldap_authcn')) as $container) {
			$container = trim($container);
			if ($container === '') continue;
			$bases[] = stripos($container, 'dc=') !== false || $basedn === '' ? $container : $container . ',' . $basedn;
		}
		return $bases === [] && $basedn !== '' ? [$basedn] : $bases;
	}

	/** The first relative name of a distinguished name, without its attribute type: `CN=Staff,OU=x` gives `Staff`. */
	public static function firstValue(string $dn): string {
		if (preg_match('/\A\s*[A-Za-z][A-Za-z0-9-]*=((?:\\\\.|[^,\\\\])*)/su', $dn, $match) !== 1) return trim($dn);
		return trim(preg_replace('/\\\\(.)/su', '$1', $match[1]) ?? '');
	}

	/**
	 * Connect, bind with the service account and list the containers under the base DN: the three steps of the pinned test.
	 * @return array{steps:list<array{step:string,ok:bool,detail:string}>,containers:list<string>}
	 */
	public function check(AuthServer $server, ?string $caPem): array {
		$steps = [];
		$containers = [];
		try {
			$connection = $this->transport->open(LdapEndpoint::of($server, $caPem));
		} catch (LdapFailure $failure) {
			return ['steps' => [['step' => 'connect', 'ok' => false, 'detail' => $failure->getMessage()]], 'containers' => []];
		}
		try {
			$steps[] = ['step' => 'connect', 'ok' => true, 'detail' => ''];
			if (!$this->serviceBind($connection, $server)) {
				$steps[] = ['step' => 'bind', 'ok' => false, 'detail' => 'The directory refused the bind credentials.'];
				return ['steps' => $steps, 'containers' => []];
			}
			$steps[] = ['step' => 'bind', 'ok' => true, 'detail' => ''];
			try {
				$found = $connection->search($server->text('ldap_basedn'), '(|(objectClass=organizationalUnit)(objectClass=container))', ['dn'], 'subtree', self::MAX_CONTAINERS_LISTED);
				foreach ($found as $entry) $containers[] = $entry['dn'];
				sort($containers, SORT_NATURAL | SORT_FLAG_CASE);
				$steps[] = ['step' => 'containers', 'ok' => $containers !== [], 'detail' => $containers === [] ? 'No organizational units were found under the base DN.' : ''];
			} catch (LdapFailure $failure) {
				$steps[] = ['step' => 'containers', 'ok' => false, 'detail' => $failure->getMessage()];
			}
		} finally {
			$connection->close();
		}
		return ['steps' => $steps, 'containers' => $containers];
	}

	/**
	 * Prove a user's password against the directory.
	 * @return LdapIdentity|null null when the user is unknown, ambiguous or the password is wrong
	 * @throws LdapFailure when the directory is unreachable or refuses the service account
	 */
	public function authenticate(AuthServer $server, ?string $caPem, string $username, string $password, bool $withGroups = true): ?LdapIdentity {
		$name = self::normalizeUser($server, $username);
		if ($name === '' || $password === '' || strlen($name) > self::MAX_USER || strlen($password) > self::MAX_PASSWORD) return null;
		if ($server->flag('ldap_utf8') && (!self::utf8($name) || !self::utf8($password))) return null;
		$connection = $this->transport->open(LdapEndpoint::of($server, $caPem));
		try {
			if (!$this->serviceBind($connection, $server)) throw new LdapFailure(LdapFailure::BIND, 'The directory refused the service account.');
			$entry = $this->userEntry($connection, $server, $name);
			if ($entry === null) return null;
			// A fresh cached answer already holds the groups (Auth Refresh Time); the password is proved below either way.
			$groups = $withGroups ? $this->groups($connection, $server, $name, $entry) : [];
			return $connection->bind($entry['dn'], $password) ? new LdapIdentity($entry['dn'], $groups) : null;
		} finally {
			$connection->close();
		}
	}

	private function serviceBind(LdapConnection $connection, AuthServer $server): bool {
		$dn = $server->text('ldap_binddn');
		$password = $server->text('ldap_bindpw');
		if ($server->flag('ldap_utf8') && (!self::utf8($dn) || !self::utf8($password))) {
			throw new LdapFailure(LdapFailure::BIND, 'The bind credentials are not valid UTF-8.');
		}
		if ($dn !== '' && $password === '' && $server->flag('ldap_allow_unauthenticated')) {
			return $connection->bind($dn, '');
		}
		return $dn === '' || $password === '' ? $connection->bind(null, null) : $connection->bind($dn, $password);
	}

	private static function utf8(string $text): bool {
		return preg_match('//u', $text) === 1;
	}

	/** @return array{dn:string,attributes:array<string,list<string>>}|null the one entry that matches */
	private function userEntry(LdapConnection $connection, AuthServer $server, string $name): ?array {
		$attribute = strtolower($server->text('ldap_attr_user'));
		$filter = '(' . $attribute . '=' . self::escape($name) . ')';
		if ($server->flag('ldap_extended_enabled') && !$server->flag('ldap_rfc2307') && trim($server->text('ldap_extended_query')) !== '') {
			$filter = '(&' . $filter . '(' . trim($server->text('ldap_extended_query')) . '))';
		}
		$scope = $server->text('ldap_scope') === 'one' ? 'one' : 'subtree';
		$found = [];
		foreach (self::containerBases($server) as $base) {
			foreach ($connection->search($base, $filter, ['dn', $attribute, strtolower($server->text('ldap_attr_member'))], $scope, 2) as $entry) {
				$found[$entry['dn']] = $entry;
			}
		}
		return count($found) === 1 ? array_values($found)[0] : null;
	}

	/**
	 * @param array{dn:string,attributes:array<string,list<string>>} $entry
	 * @return list<string>
	 */
	private function groups(LdapConnection $connection, AuthServer $server, string $name, array $entry): array {
		$member = strtolower($server->text('ldap_attr_member'));
		if (!$server->flag('ldap_rfc2307')) {
			$names = array_map(self::firstValue(...), $entry['attributes'][$member] ?? []);
			return array_values(array_unique(array_filter($names, static fn(string $group): bool => $group !== '')));
		}
		$subject = $server->flag('ldap_rfc2307_userdn') ? $entry['dn'] : $name;
		$class = $server->text('ldap_attr_groupobj', 'posixGroup');
		$filter = '(&(objectClass=' . self::escape($class) . ')(' . $member . '=' . self::escape($subject) . ')';
		$query = trim($server->text('ldap_extended_query'));
		$filter .= $server->flag('ldap_extended_enabled') && $query !== '' ? '(' . $query . '))' : ')';
		$bases = $server->flag('ldap_rfc2307_basedn_groups') && trim($server->text('ldap_basedn')) !== '' ? [$server->text('ldap_basedn')] : self::containerBases($server);
		$attribute = strtolower($server->text('ldap_attr_group'));
		$groups = [];
		foreach ($bases as $base) {
			foreach ($connection->search($base, $filter, [$attribute], 'subtree', 500) as $group) {
				foreach ($group['attributes'][$attribute] ?? [] as $value) {
					if ($value !== '') $groups[$value] = true;
				}
			}
		}
		return array_map('strval', array_keys($groups));
	}
}
