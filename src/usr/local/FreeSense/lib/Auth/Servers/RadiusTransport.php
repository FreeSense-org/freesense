<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Servers;

/** Sends one RADIUS request and returns the datagram that answers it, or null when nothing arrives in time. */
interface RadiusTransport {
	/** @throws RadiusFailure when the address cannot be used */
	public function exchange(string $host, int $port, string $packet, int $timeout): ?string;
}
