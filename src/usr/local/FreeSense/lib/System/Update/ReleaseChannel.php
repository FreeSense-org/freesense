<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

use JsonException;

/**
 * Reads a channel (`v2/channels/<name>.json` + `.sig`) and the release manifest it names, and returns a `Release` only when every
 * rule holds: a signer whose role the trust metadata allows for this channel, the document is for this channel, the sequence is not
 * below the highest this device has seen, the channel has not expired, the manifest has the pinned sha256 and a signing-role signature,
 * and its id is the one the channel names. A rollback is a channel revision with a higher sequence that names an older release; it is
 * accepted like any other.
 */
final readonly class ReleaseChannel {
	public const string SCHEMA = 'freesense.v2-channel/v2';
	public const array NAMES = ['test', 'devel', 'stable'];
	public const int MAX_BYTES = 8192;

	public function __construct(private ReleaseFetcher $fetcher, private SignatureVerifier $verifier, private string $baseUrl) {}

	/** @throws UpdateRefused */
	public function read(string $channel, TrustMetadata $trust, int $highestSequence, int $now): Release {
		if (!in_array($channel, self::NAMES, true)) {
			throw new UpdateRefused('That update channel does not exist.', UpdateRefused::SCHEMA);
		}
		$roles = $trust->rolesFor($channel);
		if ($roles === []) {
			throw new UpdateRefused('The trust information does not allow any key to sign this channel.', UpdateRefused::ROLE);
		}
		$path = 'v2/channels/' . $channel . '.json';
		$json = $this->fetcher->fetch($this->baseUrl . $path, self::MAX_BYTES);
		$signature = $this->fetcher->fetch($this->baseUrl . $path . '.sig', 256);
		if (!$this->signedBy($json, $signature, $trust->keysFor($roles))) {
			// A valid signature by a trusted key whose role the channel does not allow is a wrong-role failure, not a forgery.
			throw $this->signedBy($json, $signature, $trust->keysFor(TrustMetadata::ROLES))
				? new UpdateRefused('The channel is signed by a key that may not sign it.', UpdateRefused::ROLE)
				: new UpdateRefused('The channel information is not signed by a trusted key.', UpdateRefused::SIGNATURE);
		}
		try {
			$data = json_decode($json, true, 8, JSON_THROW_ON_ERROR);
		} catch (JsonException) {
			$data = null;
		}
		$updated = is_array($data) ? UpdateTime::parse($data['updated'] ?? null) : null;
		$expires = is_array($data) ? UpdateTime::parse($data['expires'] ?? null) : null;
		$release = is_array($data) && is_array($data['release'] ?? null) ? $data['release'] : [];
		if (!is_array($data) || ($data['schema'] ?? null) !== self::SCHEMA || ($data['channel'] ?? null) !== $channel || !is_int($data['sequence'] ?? null)
			|| $data['sequence'] < 1 || $updated === null || $expires === null || !is_string($release['id'] ?? null) || preg_match(ReleaseManifest::ID, $release['id']) !== 1
			|| ($release['manifest'] ?? null) !== 'v2/releases/' . $release['id'] . '.json' || !is_string($release['sha256'] ?? null)
			|| preg_match('/\A[0-9a-f]{64}\z/', $release['sha256']) !== 1) {
			throw new UpdateRefused('The channel information is not valid.', UpdateRefused::SCHEMA);
		}
		if ($data['sequence'] < $highestSequence) {
			throw new UpdateRefused('The channel went back to an older revision than this system has seen. The update is refused.', UpdateRefused::SEQUENCE);
		}
		if ($now >= $expires) {
			throw new UpdateRefused('The channel information has expired. Updates are blocked until it is renewed; the running system is not affected.', UpdateRefused::EXPIRED);
		}
		return new Release($channel, $data['sequence'], $expires, $release['sha256'], $this->manifest($release['manifest'], $release['sha256'], $release['id'], $trust));
	}

	/** @throws UpdateRefused */
	private function manifest(string $path, string $sha256, string $id, TrustMetadata $trust): ReleaseManifest {
		$json = $this->fetcher->fetch($this->baseUrl . $path, ReleaseManifest::MAX_BYTES);
		$signature = $this->fetcher->fetch($this->baseUrl . $path . '.sig', 256);
		if (!hash_equals($sha256, hash('sha256', $json))) {
			throw new UpdateRefused('The release information does not match what the channel announced.', UpdateRefused::MANIFEST);
		}
		if (!$this->signedBy($json, $signature, $trust->keysFor(['signing']))) {
			throw new UpdateRefused('The release information is not signed by a trusted key.', UpdateRefused::SIGNATURE);
		}
		$manifest = ReleaseManifest::parse($json);
		if ($manifest->id !== $id) {
			throw new UpdateRefused('The release information is for a different release than the channel names.', UpdateRefused::MANIFEST);
		}
		return $manifest;
	}

	/** @param list<TrustKey> $keys */
	private function signedBy(string $message, string $signature, array $keys): bool {
		foreach ($keys as $key) {
			if ($this->verifier->verify($message, $signature, $key->public)) {
				return true;
			}
		}
		return false;
	}
}
