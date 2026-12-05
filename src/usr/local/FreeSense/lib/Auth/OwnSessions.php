<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth;

use DOMDocument;
use DomainException;

/** The signed-in browser sessions of the requesting user (Account > Security): list them, sign one out. */
final readonly class OwnSessions {
	public function __construct(private DOMDocument $doc, private ApiIdentity $identity, private SessionKeys $sessions) {
		if (!$identity->allows(ApiPermission::OwnApiKeys)) throw new DomainException('Sessions are unavailable.');
	}

	/** @return array{revision:string,sessions:list<array<string,mixed>>} */
	public function read(int $now): array {
		$rows = array_map(fn(array $row): array => $row + ['current' => $this->identity->usesKey($row['id'])],
			$this->sessions->ownedBy($this->doc, $this->identity->username, $now));
		return ['revision' => $this->revision($rows), 'sessions' => $rows];
	}

	/** @return array{signedOut:string,current:bool} */
	public function signOut(string $id, string $revision, int $now): array {
		if (!$this->identity->allows(ApiPermission::RevokeOwnApiKeys)) throw new DomainException('This credential cannot sign sessions out.');
		if (!hash_equals($this->read($now)['revision'], $revision)) throw new DomainException('Your sessions changed. Refresh before signing one out.');
		if (!$this->sessions->end($this->doc, $this->identity->username, $id)) throw new DomainException('That session is no longer signed in.');
		return ['signedOut' => $id, 'current' => $this->identity->usesKey($id)];
	}

	/** Covers who is signed in, not when they were last active, so the page stays valid while the others keep working. */
	private function revision(array $rows): string {
		return hash('sha256', "own-sessions-v1\0" . $this->identity->username . "\0" . implode(',', array_map(static fn(array $row): string => $row['id'] . ':' . $row['created'], $rows)));
	}
}
