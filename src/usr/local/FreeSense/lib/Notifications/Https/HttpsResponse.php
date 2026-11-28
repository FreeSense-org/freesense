<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications\Https;

/** The status and the first bytes of the body of an answer. Redirects are reported as they are, never followed. */
final readonly class HttpsResponse {
	public function __construct(public int $status, public string $body) {}
}
