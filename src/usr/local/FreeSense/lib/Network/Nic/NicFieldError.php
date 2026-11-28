<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Nic;

/** One refused input: the field, a stable machine code and an English message. */
final readonly class NicFieldError {
	public function __construct(public string $field, public string $code, public string $message) {}
}
