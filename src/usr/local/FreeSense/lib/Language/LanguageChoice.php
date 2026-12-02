<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Language;

/* The language of a request: the account's choice, else the system language, else English. Only discovered codes count. */
final readonly class LanguageChoice {
	public const string DEFAULT = 'en_US';

	/** @param list<string> $available The codes of the discovered languages. */
	public function __construct(private array $available) {}

	public function choose(?string ...$candidates): string {
		foreach ($candidates as $code) {
			if ($code !== null && $code !== '' && ($code === self::DEFAULT || in_array($code, $this->available, true))) {
				return $code;
			}
		}
		return self::DEFAULT;
	}
}
