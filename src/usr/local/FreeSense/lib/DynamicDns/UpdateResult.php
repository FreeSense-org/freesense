<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns;

/** Outcome of one update, with a message that is safe to show and to log. */
final readonly class UpdateResult {
	private function __construct(public bool $ok, public string $message) {}

	public static function success(string $message = 'IP address updated successfully.'): self {
		return new self(true, $message);
	}

	public static function failure(string $message): self {
		return new self(false, $message);
	}
}
