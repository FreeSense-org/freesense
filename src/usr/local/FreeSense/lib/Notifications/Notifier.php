<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications;

/** One delivery channel. An implementation returns a result and never throws or reveals a stored secret. */
interface Notifier {
	public function channel(): Channel;

	/** Whether the saved settings hold everything this channel needs, so a test or a delivery can start. */
	public function configured(): bool;

	public function send(Notice $notice, string $host): DeliveryResult;
}
