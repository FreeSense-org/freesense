<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\TwoFactor;

use DOMDocument;
use DOMElement;
use DOMXPath;
use OutOfBoundsException;

/**
 * The two-factor facts of the accounts in a configuration document:
 * `system/user/totp/{secret,recovery*}` (enrolled), `system/user/totprequired` and `system/group/totprequired` (required).
 * The secret is stored as the other credentials of the configuration are; a configuration backup contains it.
 */
final readonly class TwoFactorAccounts {
	private DOMXPath $path;

	public function __construct(private DOMDocument $document) {
		$this->path = new DOMXPath($document);
	}

	/** The base32 secret of an enrolled user, or null. */
	public function secret(string $user): ?string {
		$element = $this->element('user', $user);
		$secret = $element === null ? '' : trim($this->path->evaluate('string(totp/secret)', $element));
		return preg_match('/\A[A-Z2-7]{16,128}\z/', $secret) === 1 ? $secret : null;
	}

	/** True when a `totp` element exists, readable or not: an unreadable one never turns the second factor off. */
	public function enrolled(string $user): bool {
		$element = $this->element('user', $user);
		return $element !== null && $this->path->evaluate('boolean(totp)', $element);
	}

	public function recoveryRemaining(string $user): int {
		$element = $this->element('user', $user);
		return $element === null ? 0 : (int)$this->path->evaluate('count(totp/recovery)', $element);
	}

	/**
	 * Required for the account itself or for one of its groups.
	 * @param list<string> $remoteGroups group names an authentication server reported for this sign-in
	 */
	public function required(string $user, array $remoteGroups = []): bool {
		$element = $this->element('user', $user);
		return $element !== null && ($this->marked('user', $user) || $this->requiringGroups($user, $remoteGroups) !== []);
	}

	/**
	 * The groups that require the second factor from this user.
	 * @param list<string> $remoteGroups
	 * @return list<string>
	 */
	public function requiringGroups(string $user, array $remoteGroups = []): array {
		$element = $this->element('user', $user);
		$uid = $element === null ? '' : $this->path->evaluate('string(uid)', $element);
		$names = [];
		foreach ($this->path->query('/freesense/system/group[totprequired]') as $group) {
			$name = $this->path->evaluate('string(name)', $group);
			if ($this->path->evaluate('string(scope)', $group) === 'remote') {
				if (in_array($name, $remoteGroups, true)) $names[] = $name;
			} elseif ($element !== null && ($name === 'all' || ($uid !== '' && $this->path->evaluate('boolean(member[.=' . DOMXPath::quote($uid) . '])', $group)))) {
				$names[] = $name;
			}
		}
		return $names;
	}

	/** Whether the account's or the group's own "require" mark is set. */
	public function marked(string $target, string $name): bool {
		$element = $this->element($target, $name);
		return $element !== null && $this->path->evaluate('boolean(totprequired)', $element);
	}

	/** True when the mark changed. */
	public function mark(string $target, string $name, bool $required): bool {
		$element = $this->element($target, $name) ?? throw new OutOfBoundsException('Unknown user or group.');
		if ($this->marked($target, $name) === $required) return false;
		$this->remove($element, 'totprequired');
		if ($required) $element->appendChild($this->document->createElement('totprequired'));
		return true;
	}

	/** @param list<string> $digests recovery code digests */
	public function enable(string $user, string $secret, array $digests): void {
		$element = $this->element('user', $user) ?? throw new OutOfBoundsException('Unknown user.');
		$this->remove($element, 'totp');
		$totp = $element->appendChild($this->document->createElement('totp'));
		$totp->appendChild($this->document->createElement('secret'))->textContent = $secret;
		foreach ($digests as $digest) $totp->appendChild($this->document->createElement('recovery'))->textContent = $digest;
	}

	/** Remove one matching recovery code. False when none matches. */
	public function consumeRecovery(string $user, string $digest): bool {
		$element = $this->element('user', $user);
		if ($element === null) return false;
		$match = null;
		foreach ($this->path->query('totp/recovery', $element) as $stored) {
			if (hash_equals(trim($stored->textContent), $digest)) $match = $stored;
		}
		$match?->parentNode->removeChild($match);
		return $match !== null;
	}

	public function disable(string $user): bool {
		$element = $this->element('user', $user);
		if ($element === null || !$this->enrolled($user)) return false;
		$this->remove($element, 'totp');
		return true;
	}

	/** @return array<string,array{enrolled:bool,marked:bool,required:bool}> every local user */
	public function all(): array {
		$all = [];
		foreach ($this->users() as $name) {
			$all[$name] = ['enrolled' => $this->enrolled($name), 'marked' => $this->marked('user', $name), 'required' => $this->required($name)];
		}
		return $all;
	}

	/** @return list<string> the names of the local users */
	public function users(): array {
		return $this->names('user');
	}

	/** @return list<string> */
	public function groups(): array {
		return $this->names('group');
	}

	private function names(string $kind): array {
		$names = [];
		foreach ($this->path->query("/freesense/system/{$kind}/name") as $name) {
			if ($name->textContent !== '') $names[] = $name->textContent;
		}
		return array_values(array_unique($names));
	}

	private function element(string $kind, string $name): ?DOMElement {
		if ($name === '' || !in_array($kind, ['user', 'group'], true)) return null;
		$found = $this->path->query("/freesense/system/{$kind}[name=" . DOMXPath::quote($name) . ']');
		$element = $found->length === 1 ? $found->item(0) : null;
		return $element instanceof DOMElement ? $element : null;
	}

	private function remove(DOMElement $parent, string $name): void {
		foreach (iterator_to_array($this->path->query($name, $parent)) as $child) $parent->removeChild($child);
	}
}
