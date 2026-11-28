<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\BootEnvironments;

use FreeSense\Validation\InvalidField;

/** A boot environment name as bectl accepts it here: a letter or digit first, then letters, digits, ".", "_" and "-", at most 64 bytes. */
final readonly class BootEnvironmentName {
	public const int MAX_BYTES = 64;
	private const string PATTERN = '/\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\z/';

	private function __construct(public string $value) {}

	public static function accepts(string $value): bool {
		return preg_match(self::PATTERN, $value) === 1;
	}

	/** @throws InvalidField naming $field when the value is not a valid name */
	public static function fromInput(string $field, string $value): self {
		if (!self::accepts($value)) {
			throw new InvalidField($field, 'Use letters, digits, ".", "_" and "-", starting with a letter or digit, up to 64 characters.');
		}
		return new self($value);
	}
}
