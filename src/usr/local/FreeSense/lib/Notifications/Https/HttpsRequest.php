<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications\Https;

/** One POST of a JSON document. The target is the path and query; it can hold a secret, so nothing prints it. */
final readonly class HttpsRequest {
	public function __construct(public string $host, public int $port, public string $target, public string $json, public bool $allowPrivate) {}
}
