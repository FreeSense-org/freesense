<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\TwoFactor;

use DOMDocument;
use DOMXPath;

/**
 * The second factor: enrolment and verification. Methods that take a document edit it; the caller commits it under the
 * configuration writer lock. Secrets and codes never appear in a message or a log.
 */
final readonly class TwoFactor {
	private TwoFactorState $state;

	public function __construct(string $directory, private Totp $totp = new Totp(), private RecoveryCodes $recovery = new RecoveryCodes()) {
		$this->state = new TwoFactorState($directory);
	}

	/**
	 * Check a code of an enrolled user: an authenticator code (each time step once) or a recovery code (consumed from the
	 * document). Too many wrong codes lock the account's codes for a while.
	 * @return ?string `totp` or `recovery`, null when refused
	 */
	public function verify(DOMDocument $document, string $user, string $typed, int $now): ?string {
		if ($this->state->locked($user, $now)) return null;
		$settings = TwoFactorSettings::fromDocument($document);
		$accounts = new TwoFactorAccounts($document);
		$secret = $accounts->secret($user);
		$step = $secret === null ? null : $this->totp->match($secret, str_replace(' ', '', $typed), $now, $settings->window);
		if ($step !== null && $this->state->useStep($user, $step)) return 'totp';
		$digest = $this->recovery->digest($typed);
		if ($digest !== null && $accounts->consumeRecovery($user, $digest)) return 'recovery';
		$this->state->failure($user, $now, $settings->failures, $settings->lockMinutes * 60);
		return null;
	}

	/**
	 * Start (or, for the sign-in step, continue) an enrolment. Nothing changes in the configuration yet.
	 * @return array{secret:string,uri:string}
	 */
	public function begin(DOMDocument $document, string $user, int $now, bool $reuse = false): array {
		$secret = $reuse ? $this->state->pending($user, $now) : null;
		if ($secret === null) {
			$secret = $this->totp->newSecret();
			$this->state->hold($user, $secret, $now);
		}
		$xpath = new DOMXPath($document);
		$host = trim($xpath->evaluate('string(/freesense/system/hostname)') . '.' . $xpath->evaluate('string(/freesense/system/domain)'), '.');
		return ['secret' => $secret, 'uri' => $this->totp->uri($secret, $user, $host)];
	}

	/**
	 * Activate the pending enrolment with its first valid code.
	 * @return ?list<string> the recovery codes, shown this once; null when the code is wrong or nothing is pending
	 */
	public function confirm(DOMDocument $document, string $user, string $typed, int $now): ?array {
		$secret = $this->state->pending($user, $now);
		if ($secret === null || $this->state->locked($user, $now)) return null;
		$settings = TwoFactorSettings::fromDocument($document);
		$step = $this->totp->match($secret, str_replace(' ', '', $typed), $now, $settings->window);
		if ($step === null || !$this->state->useStep($user, $step)) {
			$this->state->failure($user, $now, $settings->failures, $settings->lockMinutes * 60);
			return null;
		}
		[$codes, $digests] = $this->newCodes($settings->recoveryCodes);
		(new TwoFactorAccounts($document))->enable($user, $secret, $digests);
		$this->state->release($user);
		return $codes;
	}

	/** @return list<string> new recovery codes replacing the old ones */
	public function regenerate(DOMDocument $document, string $user): array {
		$accounts = new TwoFactorAccounts($document);
		$secret = $accounts->secret($user) ?? throw new \OutOfBoundsException('Two-factor authentication is not enabled.');
		[$codes, $digests] = $this->newCodes(TwoFactorSettings::fromDocument($document)->recoveryCodes);
		$accounts->enable($user, $secret, $digests);
		return $codes;
	}

	/** Turn the second factor off for a user and drop its pending enrolment, replay record and lock. */
	public function disable(DOMDocument $document, string $user): bool {
		$changed = (new TwoFactorAccounts($document))->disable($user);
		$this->state->forget($user);
		return $changed;
	}

	/** @return array{0:list<string>,1:list<string>} codes and their digests */
	private function newCodes(int $count): array {
		$codes = $this->recovery->generate($count);
		return [$codes, array_map(fn(string $code): string => (string)$this->recovery->digest($code), $codes)];
	}
}
