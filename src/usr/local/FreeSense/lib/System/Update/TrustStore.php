<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

use FreeSense\System\AtomicTextFile;

/**
 * Where the device gets its trust metadata. The image carries the root public key (`root.pub`) and a copy of `root.json` with its
 * `.sig`; the device keeps the newest verified copy under /var/db/freesense/update, outside the boot environments.
 *
 * Rules for a replacement fetched from the repository host: the root key must have signed it, its structure must be complete, it
 * must not be expired and its version must be higher than the current one. An equal or lower version (a stale mirror) is ignored;
 * an unreachable host keeps the current copy. The accepted version is written to the state file, and a copy older than that
 * version is refused, so deleting the stored copy cannot roll the trust back.
 */
final readonly class TrustStore {
	public const string ROOT_KEY = '/usr/share/keys/freesense/root.pub';
	public const string SHIPPED = '/usr/share/keys/freesense/root.json';
	public const string STORED = '/var/db/freesense/update/root.json';
	public const string PATH = 'v2/trust/root.json';

	public function __construct(private ReleaseFetcher $fetcher, private SignatureVerifier $verifier, private UpdateState $state, private string $baseUrl,
		private string $rootKeyFile = self::ROOT_KEY, private string $shippedFile = self::SHIPPED, private string $storedFile = self::STORED,
		private AtomicTextFile $files = new AtomicTextFile()) {}

	/**
	 * The best verified copy on this device (the shipped one or the stored one), without the network and without looking at the clock.
	 * @throws UpdateRefused
	 */
	public function load(): TrustMetadata {
		$root = $this->rootKey();
		$best = null;
		foreach ([$this->shippedFile, $this->storedFile] as $file) {
			$json = $this->files->read($file, TrustMetadata::MAX_BYTES);
			$signature = $this->files->read($file . '.sig', 256);
			if ($json === null || $signature === null) {
				continue;
			}
			try {
				$candidate = TrustMetadata::parse($json, $signature, $root, $this->verifier);
			} catch (UpdateRefused) {
				continue;
			}
			$best = $best === null || $candidate->version > $best->version ? $candidate : $best;
		}
		if ($best === null) {
			throw new UpdateRefused('This system has no trust information for updates.', UpdateRefused::TRUST);
		}
		if ($best->version < $this->state->trustVersion()) {
			throw new UpdateRefused('The trust information on this system is older than one it accepted before.', UpdateRefused::TRUST);
		}
		return $best;
	}

	/**
	 * The trust metadata after an attempt to renew it from the repository host.
	 * @throws UpdateRefused
	 */
	public function refresh(int $now): TrustMetadata {
		$current = $this->load();
		try {
			$json = $this->fetcher->fetch($this->baseUrl . self::PATH, TrustMetadata::MAX_BYTES);
			$signature = $this->fetcher->fetch($this->baseUrl . self::PATH . '.sig', 256);
		} catch (UpdateRefused $error) {
			if ($error->reason !== UpdateRefused::NETWORK) {
				throw $error;
			}
			return $current;
		}
		$candidate = TrustMetadata::parse($json, $signature, $this->rootKey(), $this->verifier);
		if ($candidate->version <= $current->version) {
			return $current;
		}
		if ($candidate->expired($now)) {
			throw new UpdateRefused('The new trust information has expired.', UpdateRefused::EXPIRED);
		}
		$this->files->write($this->storedFile, $json, 0600);
		$this->files->write($this->storedFile . '.sig', $signature, 0600);
		$this->state->recordTrust($candidate->version);
		return $candidate;
	}

	private function rootKey(): string {
		$text = $this->files->read($this->rootKeyFile, 4096);
		$key = $text === null ? null : $this->verifier->keyFromFile($text);
		return $key ?? throw new UpdateRefused('This system has no FreeSense root key for updates.', UpdateRefused::TRUST);
	}
}
