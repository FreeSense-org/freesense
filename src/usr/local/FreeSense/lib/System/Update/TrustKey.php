<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

/** One key of the trust metadata: its id, role (signing or promote), base64 raw public key and whether it is still active. */
final readonly class TrustKey {
	public function __construct(public string $id, public string $role, public string $public, public bool $active) {}
}
