<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications;

/** A notice waiting for delivery, the channels that still have to receive it and the attempts made so far. */
final readonly class QueuedNotice {
	/** @param list<Channel> $channels */
	public function __construct(public string $id, public Notice $notice, public array $channels, public int $attempts) {}
}
