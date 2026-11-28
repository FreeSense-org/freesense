<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Sysctl;

use FreeSense\Validation\InvalidField;

/** The name of one kernel setting (an OID such as net.inet.tcp.blackhole). Only the 1.2 name characters are accepted. */
final readonly class TunableName {
	public const int MAX_BYTES = 128;

	private function __construct(public string $value) {}

	public static function parse(string $text): self {
		if ($text === '') {
			throw new InvalidField('tunable', 'Enter the name of a kernel setting.');
		}
		if (strlen($text) > self::MAX_BYTES) {
			throw new InvalidField('tunable', 'The name may be at most ' . self::MAX_BYTES . ' characters long.');
		}
		if (preg_match('/\A[A-Za-z0-9._%-]+\z/D', $text) !== 1) {
			throw new InvalidField('tunable', 'The name may only contain letters, digits, ".", "-", "_" and "%".');
		}
		if (!str_contains($text, '.') || str_starts_with($text, '.') || str_ends_with($text, '.') || str_contains($text, '..')) {
			throw new InvalidField('tunable', 'Enter a dotted setting name such as net.inet.tcp.blackhole.');
		}
		return new self($text);
	}

	public function id(): string {
		return md5($this->value);
	}
}
