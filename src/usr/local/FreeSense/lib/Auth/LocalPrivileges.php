<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth;

use DOMElement;
use DOMXPath;
use FreeSense\Config\XmlFields;

/** Resolve grants from the enabled local owner and its explicitly configured local groups. */
final readonly class LocalPrivileges {
	private function __construct(public ?string $uid, public array $grants) {}

	public function allowsDirectoryPassword(): bool {
		return !in_array(self::ADMINISTRATOR, $this->grants, true) && !in_array('page-all', $this->grants, true);
	}

	public static function resolve(DOMXPath $path, string $username, int $now): ?self {
		$users = $path->query('/freesense/system/user[name=' . DOMXPath::quote($username) . ']');
		if ($username === '' || $users->length !== 1 || $path->evaluate('count(/freesense/system)') !== 1.0) {
			return null;
		}
		$user = $users->item(0);
		if (XmlFields::optionalText($user, 'name') !== $username || $path->evaluate('boolean(disabled)', $user)
			|| !in_array(XmlFields::optionalText($user, 'scope'), [null, 'system', 'user'], true)) {
			return null;
		}
		$expires = XmlFields::optionalText($user, 'expires');
		if ($expires !== null && $expires !== '' && strtotime($expires) <= $now) {
			return null;
		}
		$grants = self::grants($path, $user);
		$uid = XmlFields::optionalText($user, 'uid');
		if ($uid === null) {
			return new self(null, array_values(array_filter($grants, static fn(string $grant): bool => $grant !== self::ADMINISTRATOR)));
		}
		if (!preg_match('/^(0|[1-9][0-9]{0,9})$/D', $uid) || (int)$uid > 4294967294
			|| $path->evaluate("count(/freesense/system/user[uid = $uid])") !== 1.0) {
			return null;
		}
		$names = [];
		foreach ($path->query('/freesense/system/group/name') as $name) {
			$names[$name->textContent] = 1 + ($names[$name->textContent] ?? 0);
		}
		foreach ($path->query("/freesense/system/group[member='$uid' or name='all']") as $group) {
			$scope = XmlFields::optionalText($group, 'scope');
			if (!in_array($scope, ['local', 'system'], true)) {
				continue;
			}
			$name = XmlFields::optionalText($group, 'name');
			if ($name === null || $name === '' || $names[$name] !== 1) {
				return null;
			}
			if ($name === 'all') {
				if ($scope !== 'system' || XmlFields::optionalText($group, 'gid') !== '1998') {
					continue;
				}
				if ($path->evaluate('count(/freesense/system/group[gid = 1998])') !== 1.0) {
					return null;
				}
			} else {
				// XPath compares the string value of a node. Require each matching UID to be plain text.
				foreach ($path->query("member[.='$uid']", $group) as $member) {
					XmlFields::text($member, allowCdata: true);
				}
			}
			array_push($grants, ...self::grants($path, $group));
		}
		return new self($uid, self::withAdministrator($path, $user, $uid, array_values(array_unique($grants))));
	}

	/**
	 * The grants of a directory-only user, one with no local account: only those of the remote groups the server reported. Null when
	 * the name belongs to a local account (enabled or not), and when no reported group gives any privilege, so such a user never
	 * signs in to an empty session. The administrator marker is never given.
	 * @param list<string> $groups
	 */
	public static function external(DOMXPath $path, string $username, array $groups): ?self {
		if ($username === '' || $path->evaluate('count(/freesense/system)') !== 1.0
			|| $path->evaluate('count(/freesense/system/user[name=' . DOMXPath::quote($username) . '])') !== 0.0) {
			return null;
		}
		// A directory-only identity has no local TOTP enrollment with which to satisfy a group's requirement.
		if ((new TwoFactor\TwoFactorAccounts($path->document))->requiringGroups($username, $groups) !== []) return null;
		$owner = (new self(null, []))->withRemoteGroups($path, $groups);
		return $owner->grants === [] ? null : $owner;
	}

	/**
	 * Add the privileges of the local groups of scope `remote` whose names an external server reported at sign-in (the pinned
	 * rule: the privileges follow the group name). Groups of any other scope, the administrator marker and unknown names add nothing.
	 * @param list<string> $names
	 */
	public function withRemoteGroups(DOMXPath $path, array $names): self {
		$grants = $this->grants;
		foreach ($names as $name) {
			$groups = $path->query('/freesense/system/group[name=' . DOMXPath::quote($name) . '][scope="remote"]');
			if ($groups->length !== 1) continue;
			array_push($grants, ...array_filter(self::grants($path, $groups->item(0)), static fn(string $grant): bool => $grant !== self::ADMINISTRATOR));
		}
		return new self($this->uid, array_values(array_unique($grants)));
	}

	/**
	 * Internal grant added for a system administrator only: a system-scope user with UID 0, or a member of the unique system
	 * `admins` group (GID 1999) that carries `page-all`. It stands for every page grant, including the grants installed
	 * packages register, but never for restrictions such as `user-config-readonly`. A configured privilege with this name is ignored.
	 */
	public const string ADMINISTRATOR = 'fs-administrator';

	/**
	 * @param list<string> $grants
	 * @return list<string>
	 */
	private static function withAdministrator(DOMXPath $path, DOMElement $user, ?string $uid, array $grants): array {
		$grants = array_values(array_filter($grants, static fn(string $grant): bool => $grant !== self::ADMINISTRATOR));
		$system = XmlFields::optionalText($user, 'scope') === 'system' && $uid === '0';
		$member = false;
		if ($uid !== null) {
			$admins = $path->query("/freesense/system/group[name='admins']");
			if ($admins->length === 1 && XmlFields::optionalText($admins->item(0), 'scope') === 'system'
				&& XmlFields::optionalText($admins->item(0), 'gid') === '1999'
				&& $path->evaluate("count(/freesense/system/group[gid = 1999])") === 1.0
				&& $path->evaluate("boolean(member[.='$uid'])", $admins->item(0))
				&& $path->evaluate("boolean(priv[.='page-all'])", $admins->item(0))) {
				$member = true;
			}
		}
		if (!$system && !$member) {
			return $grants;
		}
		$pages = array_filter(Accounts\PrivilegeCatalog::standard()->ids(), static fn(string $id): bool => str_starts_with($id, 'page-') && !isset(Accounts\PrivilegeCatalog::STRONG[$id]));
		return array_values(array_unique([...$grants, ...$pages, self::ADMINISTRATOR]));
	}

	private static function grants(DOMXPath $path, DOMElement $entry): array {
		$grants = [];
		foreach ($path->query('priv', $entry) as $grant) {
			$grants[] = XmlFields::text($grant, allowCdata: true);
		}
		return $grants;
	}
}
