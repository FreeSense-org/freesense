<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Sysctl;

use FreeSense\Validation\InvalidField;

/** The value of a tunable. The word "default" restores the built-in value; there is no way to write a space or quote. */
final readonly class TunableValue {
	public const int MAX_BYTES = 256;
	public const string DEFAULT = 'default';

	private function __construct(public string $value) {}

	public static function parse(string $text): self {
		if ($text === '') {
			throw new InvalidField('value', 'Enter a value, or "default" for the built-in value.');
		}
		if (strlen($text) > self::MAX_BYTES) {
			throw new InvalidField('value', 'The value may be at most ' . self::MAX_BYTES . ' characters long.');
		}
		if (preg_match('/\A[A-Za-z0-9.\-_%\/]+\z/D', $text) !== 1) {
			throw new InvalidField('value', 'The value may only contain letters, digits, ".", "-", "_", "%" and "/".');
		}
		return new self($text);
	}

	public function isDefault(): bool {
		return $this->value === self::DEFAULT;
	}
}
