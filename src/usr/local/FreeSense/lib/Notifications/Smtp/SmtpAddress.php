<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications\Smtp;

/**
 * The one definition of an e-mail address this system will put on an SMTP command line or in a header.
 * It is deliberately narrower than RFC 5322: ASCII, one @, no quoted words, no comments, no angle brackets.
 */
final readonly class SmtpAddress {
	public const int MAX_BYTES = 254;

	private function __construct(public string $value) {}

	public static function valid(string $address): bool {
		return strlen($address) <= self::MAX_BYTES
			&& preg_match(
				'/\A[A-Za-z0-9!#$%&\'*+\/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&\'*+\/=?^_`{|}~-]+)*@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\z/D',
				$address) === 1
			&& strlen(explode('@', $address, 2)[0]) <= 64;
	}

	/** @throws \InvalidArgumentException for anything that is not a plain address, including line breaks and brackets */
	public static function parse(string $address): self {
		if (!self::valid($address)) {
			throw new \InvalidArgumentException('Not a plain e-mail address.');
		}
		return new self($address);
	}
}
