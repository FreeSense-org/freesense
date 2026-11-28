<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Sysctl;

use FreeSense\Validation\InvalidField;

/** One saved custom tunable: a validated name and value plus an optional one-line note. */
final readonly class Tunable {
	public const int MAX_DESCRIPTION = 256;

	public function __construct(public TunableName $name, public TunableValue $value, public string $description = '') {
		if (strlen($description) > self::MAX_DESCRIPTION || preg_match('/[\x00-\x1f\x7f]/', $description) === 1 || preg_match('//u', $description) !== 1) {
			throw new InvalidField('descr', 'The description must be one line of at most ' . self::MAX_DESCRIPTION . ' characters.');
		}
	}

	public function id(): string {
		return $this->name->id();
	}
}
