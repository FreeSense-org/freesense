<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Accounts;

use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Config\XmlFields;
use RuntimeException;

/**
 * system/user (including the optional `ipsecpsk`, `keephistory` and the `cert` associations), system/group, system/nextuid, system/nextgid and the
 * REST API keys of a user, in the shape the pinned
 * data uses. Elements this class does not own (customsettings, personal preferences, anything
 * unknown) are never touched, so they survive every edit; an unchanged value is never rewritten.
 *
 * @phpstan-type UserRecord
 * array{name:string,uid:string,scope:string,descr:string,fullname:?string,expires:string,disabled:bool,priv:list<string>,hash:string,keys:string,session:string,ipsecpsk:string,keephistory:bool,certs:list<string>}
 * @phpstan-type GroupRecord array{name:string,description:string,scope:string,gid:string,members:list<string>,priv:list<string>}
 */
final readonly class AccountDocument {
	private DOMXPath $path;

	public function __construct(private DOMDocument $document) {
		$this->path = new DOMXPath($document);
	}

	// ---- reads ----

	/** @return list<array<string,mixed>> */
	public function users(): array {
		$users = [];
		foreach ($this->path->query('/freesense/system/user') as $element) {
			$record = $this->userRecord($element);
			if ($record['name'] !== '') {
				$users[] = $record;
			}
		}
		return $users;
	}

	/** @return list<array<string,mixed>> */
	public function groups(): array {
		$groups = [];
		foreach ($this->path->query('/freesense/system/group') as $element) {
			$record = $this->groupRecord($element);
			if ($record['name'] !== '') {
				$groups[] = $record;
			}
		}
		return $groups;
	}

	public function user(string $name): ?array {
		$element = $this->userElement($name);
		return $element === null ? null : $this->userRecord($element);
	}

	public function group(string $name): ?array {
		$element = $this->groupElement($name);
		return $element === null ? null : $this->groupRecord($element);
	}

	public function snapshot(): AccountSnapshot {
		$users = array_map(static fn(array $u): array => ['name' => $u['name'], 'uid' => $u['uid'], 'scope' => $u['scope'],
			'disabled' => $u['disabled'], 'priv' => $u['priv']], $this->users());
		$groups = array_map(static fn(array $g): array => ['name' => $g['name'], 'scope' => $g['scope'], 'gid' => $g['gid'],
			'members' => $g['members'], 'priv' => $g['priv']], $this->groups());
		return new AccountSnapshot($users, $groups);
	}

	/** Not-revoked REST API keys of the user (managed ones included: they are removed together with the user). */
	public function apiKeys(string $name): int {
		return (int)$this->path->evaluate('count(/freesense/restapi/apitoken[username=' . DOMXPath::quote($name) . '][not(revoked)])');
	}

	/** Changes with any user, group, counter or key owner change; a password change changes it too. */
	public function revision(): string {
		$keys = [];
		foreach ($this->path->query('/freesense/restapi/apitoken/username') as $owner) {
			$keys[$owner->textContent] = 1 + ($keys[$owner->textContent] ?? 0);
		}
		ksort($keys);
		$state = ['users' => $this->users(), 'groups' => $this->groups(), 'nextuid' => $this->counter('nextuid'),
			'nextgid' => $this->counter('nextgid'), 'keys' => $keys];
		return hash('sha256', 'accounts-v1' . json_encode($state, JSON_THROW_ON_ERROR));
	}

	public function counter(string $name): string {
		$system = $this->system(false);
		return $system === null ? '' : (XmlFields::optionalText($system, $name) ?? '');
	}

	// ---- writes ----

	/**
	 * Creates the user, or changes the existing one. $fields: name, descr, expires, disabled, keys (plain text),
	 * hash (a new bcrypt hash, or null to keep the credential). Optional: ipsecpsk (string; null or absent keeps it, '' removes it)
	 * and keephistory (bool; absent keeps it). Returns the UID.
	 */
	public function saveUser(?string $existing, array $fields): string {
		$element = $existing === null ? null : $this->userElement($existing);
		if ($existing !== null && $element === null) {
			throw new RuntimeException("No such user {$existing}.");
		}
		$created = $element === null;
		if ($created) {
			$uid = $this->allocate('nextuid', 2000);
			$element = $this->system(true)->appendChild($this->document->createElement('user'));
			$this->set($element, 'name', $fields['name']);
			$this->set($element, 'descr', $fields['descr']);
			$this->set($element, 'scope', 'user');
			$this->set($element, 'uid', $uid);
			$this->revokeKeys($fields['name']);
			$this->joinAll($uid);
		}
		$old = $this->userRecord($element);
		if (!$created && $old['name'] !== $fields['name']) {
			$this->renameKeys($old['name'], $fields['name']);
		}
		$this->set($element, 'name', $fields['name']);
		if ($created || $old['descr'] !== $fields['descr'] || ($old['fullname'] !== null && $old['fullname'] !== $fields['descr'])) {
			$this->set($element, 'descr', $fields['descr']);
			if ($old['fullname'] !== null) {
				$this->set($element, 'fullname', $fields['descr']);
			}
		}
		$rotate = ($old['expires'] !== $fields['expires'] && !$created) || ($fields['disabled'] && !$old['disabled'] && !$created);
		if ($created || $old['expires'] !== $fields['expires']) {
			$this->set($element, 'expires', $fields['expires']);
		}
		if ($created || $old['keys'] !== $fields['keys']) {
			$this->set($element, 'authorizedkeys', base64_encode($fields['keys']));
		}
		if ($fields['disabled'] !== $old['disabled'] || ($created && $fields['disabled'])) {
			$this->set($element, 'disabled', $fields['disabled'] ? '' : null);
		}
		if (is_string($fields['ipsecpsk'] ?? null) && $fields['ipsecpsk'] !== $old['ipsecpsk']) {
			$this->set($element, 'ipsecpsk', $fields['ipsecpsk'] === '' ? null : $fields['ipsecpsk']);
		}
		if (is_bool($fields['keephistory'] ?? null) && $fields['keephistory'] !== $old['keephistory']) {
			$this->set($element, 'keephistory', $fields['keephistory'] ? '' : null);
		}
		if ($fields['hash'] !== null) {
			foreach (['password', 'md5-hash', 'sha512-hash'] as $legacy) {
				$this->set($element, $legacy, null);
			}
			$this->set($element, 'bcrypt-hash', $fields['hash']);
			$rotate = true;
		}
		if ($rotate) {
			\FreeSense\Auth\SessionKeys::removeOwned($this->document, $fields['name']);
		}
		if ($rotate && !$created || $created) {
			$this->set($element, 'session_generation', bin2hex(random_bytes(16)));
		}
		return XmlFields::optionalText($element, 'uid') ?? '';
	}

	/** Refids of the certificates associated with the user (`system/user/cert`), in document order. @return list<string> */
	public function certificates(string $name): array {
		$element = $this->userElement($name) ?? throw new RuntimeException("No such user {$name}.");
		return $this->values($element, 'cert');
	}

	/** Associates a certificate (by refid) with the user; an existing association is left alone. */
	public function linkCertificate(string $name, string $refid): void {
		$element = $this->userElement($name) ?? throw new RuntimeException("No such user {$name}.");
		$have = $this->values($element, 'cert');
		if (!in_array($refid, $have, true)) {
			$this->list($element, 'cert', [...$have, $refid]);
		}
	}

	/** Removes the association only; the certificate itself stays in the certificate manager. */
	public function unlinkCertificate(string $name, string $refid): void {
		$element = $this->userElement($name) ?? throw new RuntimeException("No such user {$name}.");
		$this->list($element, 'cert', array_values(array_diff($this->values($element, 'cert'), [$refid])));
	}

	/** Replaces the user's group memberships (local and system groups; `all` is implicit and kept). */
	public function setMemberships(string $uid, array $groupNames): void {
		foreach ($this->path->query('/freesense/system/group') as $group) {
			$record = $this->groupRecord($group);
			if ($record['name'] === '' || $record['gid'] === AccountSnapshot::ALL_GID || $record['scope'] === 'remote') {
				continue;
			}
			$members = $record['members'];
			$want = in_array($record['name'], $groupNames, true);
			$members = $want ? array_values(array_unique([...$members, $uid])) : array_values(array_diff($members, [$uid]));
			$this->list($group, 'member', $members);
		}
	}

	public function deleteUser(string $name): void {
		$element = $this->userElement($name) ?? throw new RuntimeException("No such user {$name}.");
		$uid = XmlFields::optionalText($element, 'uid') ?? '';
		$element->parentNode->removeChild($element);
		foreach ($this->path->query('/freesense/system/group') as $group) {
			$members = $this->groupRecord($group)['members'];
			if (in_array($uid, $members, true)) {
				$this->list($group, 'member', array_values(array_diff($members, [$uid])));
			}
		}
		$this->revokeKeys($name);
	}

	/**
	 * Creates the group, or changes the existing one. $fields: name, description, scope, members (UIDs).
	 * A system group keeps its scope; the members of the `all` group stay as they are.
	 */
	public function saveGroup(?string $existing, array $fields): void {
		$element = $existing === null ? null : $this->groupElement($existing);
		if ($existing !== null && $element === null) {
			throw new RuntimeException("No such group {$existing}.");
		}
		if ($element === null) {
			$element = $this->system(true)->appendChild($this->document->createElement('group'));
			$this->set($element, 'name', $fields['name']);
			$this->set($element, 'description', $fields['description']);
			$this->set($element, 'scope', $fields['scope']);
			$this->set($element, 'gid', $this->allocate('nextgid', 2000));
			$this->list($element, 'member', $fields['scope'] === 'remote' ? [] : $fields['members']);
			return;
		}
		$old = $this->groupRecord($element);
		$this->set($element, 'name', $fields['name']);
		$this->set($element, 'description', $fields['description']);
		if ($old['scope'] !== 'system') {
			$this->set($element, 'scope', $fields['scope']);
		}
		if ($old['gid'] !== AccountSnapshot::ALL_GID) {
			$this->list($element, 'member', ($old['scope'] === 'system' ? $old['scope'] : $fields['scope']) === 'remote' ? [] : $fields['members']);
		}
	}

	public function deleteGroup(string $name): void {
		$element = $this->groupElement($name) ?? throw new RuntimeException("No such group {$name}.");
		$element->parentNode->removeChild($element);
	}

	/** @param list<string> $privileges the whole direct list after the change */
	public function setPrivileges(string $target, string $name, array $privileges): void {
		$element = $target === 'user' ? $this->userElement($name) : $this->groupElement($name);
		if ($element === null) {
			throw new RuntimeException("No such {$target} {$name}.");
		}
		$this->list($element, 'priv', $privileges);
	}

	// ---- internals ----

	private function system(bool $create): ?DOMElement {
		$root = $this->document->documentElement;
		$system = XmlFields::child($root, 'system');
		if ($system === null && $create) {
			$system = $root->appendChild($this->document->createElement('system'));
		}
		return $system;
	}

	private function userElement(string $name): ?DOMElement {
		return $this->single('/freesense/system/user[name=' . DOMXPath::quote($name) . ']', "user {$name}");
	}

	private function groupElement(string $name): ?DOMElement {
		return $this->single('/freesense/system/group[name=' . DOMXPath::quote($name) . ']', "group {$name}");
	}

	private function single(string $query, string $what): ?DOMElement {
		$found = $this->path->query($query);
		if ($found->length > 1) {
			throw new RuntimeException("The configuration lists {$what} more than once; fix the configuration first.");
		}
		return $found->item(0);
	}

	/** @return array<string,mixed> */
	private function userRecord(DOMElement $element): array {
		$keys = XmlFields::optionalText($element, 'authorizedkeys') ?? '';
		$decoded = $keys === '' ? '' : base64_decode($keys, true);
		return [
			'name' => XmlFields::optionalText($element, 'name') ?? '',
			'uid' => XmlFields::optionalText($element, 'uid') ?? '',
			'scope' => XmlFields::optionalText($element, 'scope') ?? 'user',
			'descr' => XmlFields::optionalText($element, 'descr') ?? '',
			'fullname' => XmlFields::optionalText($element, 'fullname'),
			'expires' => XmlFields::optionalText($element, 'expires') ?? '',
			'disabled' => XmlFields::child($element, 'disabled') !== null,
			'priv' => $this->values($element, 'priv'),
			'hash' => XmlFields::optionalText($element, 'bcrypt-hash') ?? XmlFields::optionalText($element, 'sha512-hash') ?? '',
			'keys' => is_string($decoded) ? $decoded : '',
			'session' => XmlFields::optionalText($element, 'session_generation') ?? '',
			'ipsecpsk' => XmlFields::optionalText($element, 'ipsecpsk') ?? '',
			'keephistory' => XmlFields::child($element, 'keephistory') !== null,
			'certs' => $this->values($element, 'cert'),
		];
	}

	/** @return array<string,mixed> */
	private function groupRecord(DOMElement $element): array {
		return [
			'name' => XmlFields::optionalText($element, 'name') ?? '',
			'description' => XmlFields::optionalText($element, 'description') ?? '',
			'scope' => XmlFields::optionalText($element, 'scope') ?? 'local',
			'gid' => XmlFields::optionalText($element, 'gid') ?? '',
			'members' => $this->values($element, 'member'),
			'priv' => $this->values($element, 'priv'),
		];
	}

	/** @return list<string> */
	private function values(DOMElement $parent, string $name): array {
		$values = [];
		foreach ($parent->childNodes as $child) {
			if ($child instanceof DOMElement && $child->tagName === $name) {
				$values[] = XmlFields::text($child, allowCdata: true);
			}
		}
		return $values;
	}

	/** Sets a single text child; null removes it, '' makes an empty element. An equal value is left alone. */
	private function set(DOMElement $parent, string $name, ?string $value): void {
		$existing = XmlFields::child($parent, $name);
		if ($value === null) {
			if ($existing !== null) {
				$parent->removeChild($existing);
			}
			return;
		}
		if ($existing === null) {
			$existing = $parent->appendChild($this->document->createElement($name));
		} elseif ($existing->textContent === $value && !$existing->firstElementChild) {
			return;
		}
		while ($existing->firstChild !== null) {
			$existing->removeChild($existing->firstChild);
		}
		if ($value !== '') {
			$existing->appendChild($this->document->createTextNode($value));
		}
	}

	/** Makes the repeated child $name hold exactly $wanted: removes the others, appends the missing, touches nothing else. */
	private function list(DOMElement $parent, string $name, array $wanted): void {
		$have = [];
		foreach (iterator_to_array($parent->childNodes) as $child) {
			if (!$child instanceof DOMElement || $child->tagName !== $name) {
				continue;
			}
			$value = XmlFields::text($child, allowCdata: true);
			if (!in_array($value, $wanted, true) || in_array($value, $have, true)) {
				$parent->removeChild($child);
			} else {
				$have[] = $value;
			}
		}
		foreach ($wanted as $value) {
			if (!in_array($value, $have, true)) {
				$parent->appendChild($this->document->createElement($name))->appendChild($this->document->createTextNode($value));
				$have[] = $value;
			}
		}
	}

	/** Hands out the next UID or GID and advances the counter (kept above every id in use). */
	private function allocate(string $counter, int $first): string {
		$system = $this->system(true);
		$used = array_map('intval', array_merge(
			array_column($this->users(), $counter === 'nextuid' ? 'uid' : 'gid'), array_column($this->groups(), $counter === 'nextuid' ? 'uid' : 'gid')));
		$stored = XmlFields::optionalText($system, $counter);
		$next = max($first, preg_match('/\A[0-9]{1,10}\z/', $stored ?? '') === 1 ? (int)$stored : 0, $used === [] ? 0 : max($used) + 1);
		while (in_array($next, $used, true)) {
			$next++;
		}
		$this->set($system, $counter, (string)($next + 1));
		return (string)$next;
	}

	private function joinAll(string $uid): void {
		foreach ($this->path->query('/freesense/system/group') as $group) {
			$record = $this->groupRecord($group);
			if ($record['name'] === AccountSnapshot::ALL_GROUP && $record['gid'] === AccountSnapshot::ALL_GID) {
				$this->list($group, 'member', [...$record['members'], $uid]);
			}
		}
	}

	/** Removes every REST API key of the user, session keys included (they are ordinary key records). */
	public function revokeKeys(string $name): void {
		foreach (iterator_to_array($this->path->query('/freesense/restapi/apitoken[username=' . DOMXPath::quote($name) . ']')) as $key) {
			$key->parentNode->removeChild($key);
		}
	}

	private function renameKeys(string $old, string $new): void {
		foreach ($this->path->query('/freesense/restapi/apitoken[username=' . DOMXPath::quote($old) . ']/username') as $owner) {
			$this->set($owner->parentNode, 'username', $new);
		}
	}
}
