<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth;

use RuntimeException;

/** A sign-in that did not produce a session. The code and message are safe to send to any client. */
final class SignInRefused extends RuntimeException {
	public const string INVALID = 'invalid_credentials';
	public const string BLOCKED = 'login_blocked';
	public const string SECOND_FACTOR = 'second_factor_required';
	public const string RADIUS_CHALLENGE = 'radius_challenge';

	public function __construct(public readonly int $status, public readonly string $reason, string $message) {
		parent::__construct($message);
	}

	/** One answer for an unknown user, a wrong password, a disabled account and an expired account. */
	public static function invalid(): self {
		return new self(401, self::INVALID, 'The user name or password is incorrect.');
	}

	/** The password was right and the account needs its code as well. Only a correct password ever receives this. */
	public static function secondFactor(): self {
		return new self(401, self::SECOND_FACTOR, 'Enter the code from your authenticator app or a recovery code.');
	}

	/** The RADIUS server asked a question after the password: the message is its prompt (printable text, at most 200 bytes). */
	public static function challenge(string $prompt): self {
		return new self(401, self::RADIUS_CHALLENGE, $prompt === '' ? 'Enter the answer to the question of the authentication server.' : $prompt);
	}

	/** One answer for every refused attempt that carried a code: it does not say which part was wrong. */
	public static function invalidWithCode(): self {
		return new self(401, self::INVALID, 'The user name, password or code is incorrect.');
	}

	public static function blocked(): self {
		return new self(403, self::BLOCKED, 'Too many failed sign-in attempts. Try again later.');
	}
}
