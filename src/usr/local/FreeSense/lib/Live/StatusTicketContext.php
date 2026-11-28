<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Live;

use InvalidArgumentException;

/** Bind an upgrade to the exact public authority, issuing peer, approval and supervised worker. */
final readonly class StatusTicketContext {
	private function __construct(public string $origin, public string $peer, public string $approval, public string $instance) {}

	public static function httpsOrigin(string $address, int $port): string {
		return StatusWebSocket::lanOrigin($address . ':' . $port) ?? throw new InvalidArgumentException('Invalid HTTPS authority.');
	}

	public static function origin(LiveEndpoint $endpoint): string {
		return self::httpsOrigin(...$endpoint->liveListener());
	}

	public function matches(self $other): bool {
		return get_object_vars($this) === get_object_vars($other);
	}

	public static function lan(LiveEndpoint $endpoint, string $peer, string $instance): self {
		if (!$endpoint->allowsClient($peer) || !preg_match('/\A[a-f0-9]{64}\z/', $instance)) {
			throw new InvalidArgumentException('Invalid LAN stream peer or instance.');
		}
		return new self(self::origin($endpoint), $peer, $endpoint->liveApproval(), $instance);
	}
}
