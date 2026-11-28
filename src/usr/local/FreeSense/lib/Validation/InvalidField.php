<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Validation;

use InvalidArgumentException;

/** A domain constraint that an editor can present at a specific input. */
final class InvalidField extends InvalidArgumentException {
	public function __construct(public readonly string $field, string $message) {
		parent::__construct($message);
	}
}
