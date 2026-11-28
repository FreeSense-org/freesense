<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth;

use RuntimeException;

/** A sign-in that did not produce a session. The code and message are safe to send to any client. */
final class SignInRefused extends RuntimeException {
	public const string INVALID = 'invalid_credentials';
	public const string BLOCKED = 'login_blocked';
	public const string FORBIDDEN = 'forbidden';

	public function __construct(public readonly int $status, public readonly string $reason, string $message) {
		parent::__construct($message);
	}

	/** One answer for an unknown user, a wrong password, a disabled account and an expired account. */
	public static function invalid(): self {
		return new self(401, self::INVALID, 'The user name or password is incorrect.');
	}

	public static function blocked(): self {
		return new self(403, self::BLOCKED, 'Too many failed sign-in attempts. Try again later.');
	}

	public static function noAccess(): self {
		return new self(403, self::FORBIDDEN, 'This account cannot use the management interface.');
	}
}
