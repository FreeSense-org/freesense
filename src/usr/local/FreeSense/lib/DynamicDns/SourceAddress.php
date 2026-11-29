<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns;

/** The local address of a monitored interface or gateway group, or why there is none. */
final readonly class SourceAddress {
	private function __construct(public ?string $address, public ?string $role, public string $error) {}

	public static function of(string $address, ?string $role): self {
		return new self($address, $role, '');
	}

	public static function unavailable(string $error, ?string $role = null): self {
		return new self(null, $role, $error);
	}
}
