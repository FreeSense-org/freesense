<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications;

/** The outcome of one delivery attempt. `retry` marks a failure that a later attempt may cure (network, 4xx), not a refusal. */
final readonly class DeliveryResult {
	private function __construct(public Channel $channel, public bool $ok, public string $message, public bool $retry) {}

	public static function sent(Channel $channel, string $message): self {
		return new self($channel, true, $message, false);
	}

	public static function failed(Channel $channel, string $message, bool $retry = false): self {
		return new self($channel, false, $message, $retry);
	}
}
