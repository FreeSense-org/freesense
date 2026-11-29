<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Accounts;

use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Config\ConfigurationDocument;
use InvalidArgumentException;
use RuntimeException;

/**
 * The administrator (UID 0) in the pinned 1.2 account format, and the states the console reports for it.
 * A fresh configuration carries `admin` without any bcrypt-hash: such a user is not an OS account and cannot sign in
 * until a password is set (AccountService::resetAdministratorPassword). Nothing here sees a plaintext password.
 */
final class AdministratorAccount {
	/** A bcrypt hash an installer may carry: cost 10 to 31, 53 characters of salt and digest. */
	private const string HASH = '/\A\$2[aby]\$(1[0-9]|2[0-9]|3[01])\$[.\/A-Za-z0-9]{53}\z/';

	public static function validHash(string $hash): bool {
		return preg_match(self::HASH, $hash) === 1;
	}

	/** @return string set | locked (no password) | disabled | missing */
	public static function state(DOMDocument $document, string $uid = '0'): string {
		$user = self::find(new AccountDocument($document), $uid);
		if ($user === null) {
			return 'missing';
		}
		return $user['hash'] === '' || $user['hash'] === '*' ? 'locked' : ($user['disabled'] ? 'disabled' : 'set');
	}

	public static function name(DOMDocument $document, string $uid = '0'): string {
		return self::find(new AccountDocument($document), $uid)['name'] ?? 'admin';
	}

	/** Pure: the configuration with the installer's hash on the administrator. Deterministic, so a retry yields the same bytes. */
	public static function withHash(string $xml, string $hash, string $uid = '0'): string {
		if (!self::validHash($hash)) {
			throw new InvalidArgumentException('The administrator password hash is not a bcrypt hash.');
		}
		$document = ConfigurationDocument::parse($xml);
		$users = (new DOMXPath($document))->query('/freesense/system/user[uid=' . DOMXPath::quote($uid) . ']');
		if ($users->length !== 1 || !$users->item(0) instanceof DOMElement) {
			throw new RuntimeException('The configuration has no single administrator to receive the password.');
		}
		$user = $users->item(0);
		foreach (iterator_to_array($user->childNodes) as $child) {
			if ($child instanceof DOMElement && in_array($child->tagName, ['bcrypt-hash', 'password', 'md5-hash', 'sha512-hash'], true)) {
				$user->removeChild($child);
			}
		}
		$element = $document->createElement('bcrypt-hash');
		$element->appendChild($document->createTextNode($hash));
		$anchor = null;
		foreach ($user->childNodes as $child) {
			if ($child instanceof DOMElement && $child->tagName === 'uid') {
				$anchor = $child;
			}
		}
		$user->insertBefore($element, $anchor);
		$result = $document->saveXML();
		if (!is_string($result)) {
			throw new RuntimeException('Could not serialize the configuration.');
		}
		return $result;
	}

	/**
	 * Puts back what the pinned rc.initial.password restores: the administrator by UID (as `admin` when absent), system
	 * scope, a re-enabled account, the `all` and `admins` groups (page-all, member), and the id counters. Other users,
	 * groups and elements are untouched; an existing value is not rewritten.
	 */
	public static function ensure(DOMDocument $document, string $uid = '0'): void {
		$path = new DOMXPath($document);
		$root = $document->documentElement;
		$system = $path->query('/freesense/system')->item(0) ?? $root->appendChild($document->createElement('system'));
		$text = static function (DOMElement $parent, string $tag, string $value) use ($document): void {
			$parent->appendChild($document->createElement($tag))->appendChild($document->createTextNode($value));
		};
		$group = static function (string $name, string $gid, string $description, array $priv) use ($text, $document, $path, $system, $uid): void {
			$found = $path->query('./group[name=' . DOMXPath::quote($name) . ']', $system)->item(0);
			if ($found === null) {
				$found = $system->appendChild($document->createElement('group'));
				foreach (['name' => $name, 'description' => $description, 'scope' => 'system', 'gid' => $gid] as $tag => $value) {
					$text($found, $tag, $value);
				}
			}
			if ($path->query('./member[.=' . DOMXPath::quote($uid) . ']', $found)->length === 0) {
				$text($found, 'member', $uid);
			}
			foreach ($priv as $grant) {
				if ($path->query('./priv[.=' . DOMXPath::quote($grant) . ']', $found)->length === 0) {
					$text($found, 'priv', $grant);
				}
			}
		};
		$group(AccountSnapshot::ALL_GROUP, AccountSnapshot::ALL_GID, 'All Users', []);
		$group(AccountSnapshot::ADMIN_GROUP, '1999', 'System Administrators', ['page-all']);
		$user = $path->query('./user[uid=' . DOMXPath::quote($uid) . ']', $system)->item(0);
		if ($user === null) {
			$user = $system->appendChild($document->createElement('user'));
			foreach (['name' => 'admin', 'descr' => 'System Administrator', 'scope' => 'system', 'groupname' => 'admins', 'uid' => $uid] as $tag => $value) {
				$text($user, $tag, $value);
			}
		}
		foreach ($path->query('./disabled', $user) as $stale) {
			$user->removeChild($stale);
		}
		foreach ($path->query('./scope', $user) as $scope) {
			if ($scope->textContent !== 'system') {
				$scope->textContent = 'system';
			}
		}
		foreach (['nextuid', 'nextgid'] as $counter) {
			if ($path->query('./' . $counter, $system)->length === 0) {
				$text($system, $counter, '2000');
			}
		}
	}

	private static function find(AccountDocument $accounts, string $uid): ?array {
		foreach ($accounts->users() as $user) {
			if ($user['uid'] === $uid) {
				return $user;
			}
		}
		return null;
	}
}
