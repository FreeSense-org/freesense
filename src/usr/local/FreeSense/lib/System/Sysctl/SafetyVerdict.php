<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Sysctl;

/** The outcome of checking one name and value against the safety rules, with the reason shown to the administrator. */
final readonly class SafetyVerdict {
	public function __construct(public Sensitivity $level, public ?string $reason = null) {}
}
