<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications\Https;

use RuntimeException;

/** An HTTPS delivery that could not be made. The message is safe to show: it holds no URL, token or credential. */
final class HttpsFailure extends RuntimeException {
	public function __construct(string $message, public readonly bool $retry = false) {
		parent::__construct($message);
	}
}
