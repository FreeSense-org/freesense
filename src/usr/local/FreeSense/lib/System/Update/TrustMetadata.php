<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

use JsonException;

/**
 * `v2/trust/root.json`, verified: the keys the device trusts, the revoked key ids and which roles may sign each channel
 * (planning/update-formats.md, "Trust metadata"). `parse` accepts a document only when the root key signed its exact bytes and
 * the structure is complete; it does not look at the clock, because expired metadata blocks updates (`expired`) but never a
 * running system. Whether a newer document replaces the current one is `TrustStore`'s rule (the version only increases).
 */
final readonly class TrustMetadata {
	public const string SCHEMA = 'freesense.v2-trust/v1';
	public const array ROLES = ['signing', 'promote'];
	public const int MAX_BYTES = 65536;

	/**
	 * @param list<TrustKey> $keys
	 * @param list<string> $revoked
	 * @param array<string,list<string>> $channelRoles channel => roles allowed to sign it
	 */
	private function __construct(public int $version, public int $expires, public array $keys, public array $revoked, public array $channelRoles) {}

	/** @throws UpdateRefused */
	public static function parse(string $json, string $signature, string $rootPublicKey, SignatureVerifier $verifier): self {
		if (strlen($json) > self::MAX_BYTES || !$verifier->verify($json, $signature, $rootPublicKey)) {
			throw new UpdateRefused('The trust information is not signed by the FreeSense root key.', UpdateRefused::TRUST);
		}
		try {
			$data = json_decode($json, true, 8, JSON_THROW_ON_ERROR);
		} catch (JsonException) {
			throw new UpdateRefused('The trust information is not valid.', UpdateRefused::SCHEMA);
		}
		$expires = is_array($data) ? UpdateTime::parse($data['expires'] ?? null) : null;
		if (!is_array($data) || ($data['schema'] ?? null) !== self::SCHEMA || !is_int($data['version'] ?? null) || $data['version'] < 1 || $expires === null
			|| !is_array($data['keys'] ?? null) || !array_is_list($data['keys']) || !is_array($data['revoked'] ?? null) || !array_is_list($data['revoked'])
			|| !is_array($data['channel_roles'] ?? null)) {
			throw new UpdateRefused('The trust information is not valid.', UpdateRefused::SCHEMA);
		}
		$keys = [];
		foreach ($data['keys'] as $row) {
			$id = is_array($row) ? ($row['id'] ?? null) : null;
			if (!is_string($id) || !in_array($row['role'] ?? null, self::ROLES, true) || !is_string($row['public'] ?? null)
				|| !in_array($row['status'] ?? null, ['active', 'retired'], true) || $verifier->keyId($row['public']) !== $id || isset($keys[$id])) {
				throw new UpdateRefused('The trust information is not valid.', UpdateRefused::SCHEMA);
			}
			$keys[$id] = new TrustKey($id, $row['role'], $row['public'], $row['status'] === 'active');
		}
		foreach ($data['revoked'] as $id) {
			if (!is_string($id) || preg_match('/\A[0-9a-f]{16}\z/', $id) !== 1) {
				throw new UpdateRefused('The trust information is not valid.', UpdateRefused::SCHEMA);
			}
		}
		$roles = [];
		foreach ($data['channel_roles'] as $channel => $allowed) {
			if (!is_string($channel) || preg_match('/\A[a-z][a-z0-9-]{0,31}\z/', $channel) !== 1 || !is_array($allowed) || !array_is_list($allowed)
				|| array_diff($allowed, self::ROLES) !== []) {
				throw new UpdateRefused('The trust information is not valid.', UpdateRefused::SCHEMA);
			}
			$roles[$channel] = array_values($allowed);
		}
		return new self($data['version'], $expires, array_values($keys), array_values($data['revoked']), $roles);
	}

	public function expired(int $now): bool {
		return $now >= $this->expires;
	}

	/** A key that may be used to verify: listed, active and not revoked. */
	public function trusted(string $id): ?TrustKey {
		foreach ($this->keys as $key) {
			if ($key->id === $id) {
				return $key->active && !in_array($id, $this->revoked, true) ? $key : null;
			}
		}
		return null;
	}

	/**
	 * The trusted keys of the given roles, to try one after the other (a signature file carries no key id).
	 * @param list<string> $roles
	 * @return list<TrustKey>
	 */
	public function keysFor(array $roles): array {
		return array_values(array_filter($this->keys, fn(TrustKey $key): bool => in_array($key->role, $roles, true) && $this->trusted($key->id) !== null));
	}

	/** @return list<string> the roles that may sign the channel; empty for a channel the metadata does not know */
	public function rolesFor(string $channel): array {
		return $this->channelRoles[$channel] ?? [];
	}
}
