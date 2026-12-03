<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

/**
 * A release a channel offers, after every check: the channel (name, sequence, expiry) and the verified manifest. Holding one means
 * the signatures, the sequence rule and the manifest digest passed; it says nothing yet about this device (`ReleaseManifest::refusals`).
 */
final readonly class Release {
	public function __construct(public string $channel, public int $sequence, public int $channelExpires, public string $manifestSha256, public ReleaseManifest $manifest) {}

	public function id(): string {
		return $this->manifest->id;
	}
}
