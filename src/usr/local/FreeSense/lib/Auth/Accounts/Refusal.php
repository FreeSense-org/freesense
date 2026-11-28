<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Accounts;

/** A refused account change: 403 when the caller lacks privileges, 409 when the target is protected, 422 for invalid input. */
final readonly class Refusal {
	public function __construct(public int $status, public string $message) {}
}
