<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\Ipsec;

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
 * The Xauth / hybrid user check of mobile IPsec clients (the pinned /etc/inc/ipsec.auth-user.php that the xauth-generic plugin
 * runs with username, password and authcfg in its environment): try the configured user sources in order ("Local Database",
 * RADIUS or LDAP servers); a local user needs the "User - VPN: IPsec xauth Dialin" privilege (or administrator rights), and
 * when Group Authentication is on, membership of one of the selected groups (local groups, or the groups a RADIUS/LDAP
 * server reports). The password never reaches a log or a message.
 */
final readonly class XauthAuthenticator {
	public const string PRIVILEGE = 'user-ipsec-xauth-dialin';
	public const string NAME_PATTERN = '/\A[A-Za-z0-9_@+-][A-Za-z0-9._@+-]*\z/';

	/** @param ?Closure(string):void $log */
	public function __construct(private PasswordHasher $hasher, private AuthServers $servers, private ExternalAuthenticator $external,
		private ?Closure $log = null) {}

	/** @param string $authcfg comma-separated source names from strongswan.conf (`xauth-generic.authcfg`) */
	public function authenticate(DOMDocument $document, string $username, string $password, string $authcfg, int $now): bool {
		if ($username === '' || strlen($username) > PasswordSignIn::MAX_USER || preg_match(self::NAME_PATTERN, $username) !== 1) {
			$this->note('invalid user authentication environment');
			return false;
		}
		if ($password === '' || strlen($password) > PasswordSignIn::MAX_PASSWORD) {
			$this->note("user '{$username}' could not authenticate.");
			return false;
		}
		$client = (new IpsecSection($document))->client();
		// Only the sources configured on the Mobile Clients tab count, whatever the plugin passes.
		$configured = array_map(static fn(string $s): string => $s === 'system' ? AuthServers::LOCAL : $s,
			array_values(array_filter(explode(',', IpsecSection::str($client, 'user_source')))));
		$modes = array_values(array_intersect(array_values(array_filter(explode(',', $authcfg))), $configured));
		$groups = IpsecSection::str($client, 'group_source') === 'enabled' ? array_values(array_filter(explode(',', IpsecSection::str($client, 'auth_groups')))) : [];
		foreach ($modes as $mode) {
			if ($mode === AuthServers::LOCAL) {
				$member = $this->local($document, $username, $password, $now);
				if ($member === null) {
					continue;
				}
				[$grants, $userGroups] = $member;
				if ((!in_array(self::PRIVILEGE, $grants, true) && !in_array(LocalPrivileges::ADMINISTRATOR, $grants, true) && !in_array('page-all', $grants, true))
					|| ($groups !== [] && array_intersect($userGroups, $groups) === [])) {
					$this->note("user '{$username}' cannot authenticate through IPsec since the required privileges are missing.");
					continue;
				}
				$this->note("user '{$username}' authenticated");
				return true;
			}
			$server = $this->servers->find($document, $mode);
			$reported = $server === null ? null : $this->external->authenticate($document, $server, $username, $password);
			if ($reported === null) {
				continue;
			}
			if ($groups !== [] && array_intersect($reported, $groups) === []) {
				$this->note("user '{$username}' cannot authenticate through IPsec since the required privileges are missing.");
				continue;
			}
			$this->note("user '{$username}' authenticated");
			return true;
		}
		$this->note("user '{$username}' could not authenticate.");
		return false;
	}

	/** @return array{list<string>,list<string>}|null grants and local group names when the password is right */
	private function local(DOMDocument $document, string $username, string $password, int $now): ?array {
		$path = new DOMXPath($document);
		$users = $path->query('/*/system/user[name=' . DOMXPath::quote($username) . ']');
		$hash = PasswordSignIn::DUMMY_HASH;
		$uid = '';
		if ($users !== false && $users->length === 1) {
			try {
				$hash = XmlFields::optionalText($users->item(0), 'bcrypt-hash') ?? XmlFields::optionalText($users->item(0), 'sha512-hash') ?? $hash;
				$uid = XmlFields::optionalText($users->item(0), 'uid') ?? '';
			} catch (InvalidArgumentException) {
			}
		}
		// The hash is always verified, so an unknown or disabled user costs the same time.
		if (!$this->hasher->verify($password, $hash) || $hash === PasswordSignIn::DUMMY_HASH) {
			return null;
		}
		$privileges = LocalPrivileges::resolve($path, $username, $now);
		if ($privileges === null) {
			return null;
		}
		$names = [];
		foreach ($path->query('/*/system/group') ?: [] as $group) {
			$members = array_map(static fn($n): string => trim($n->textContent), iterator_to_array($path->query('member', $group) ?: []));
			if ($uid !== '' && in_array($uid, $members, true)) {
				$names[] = trim($path->evaluate('string(name)', $group));
			}
		}
		return [$privileges->grants, $names];
	}

	private function note(string $line): void {
		if ($this->log !== null) {
			($this->log)($line);
		}
	}
}
