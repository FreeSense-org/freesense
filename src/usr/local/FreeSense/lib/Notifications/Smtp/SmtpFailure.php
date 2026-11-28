<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications\Smtp;

use RuntimeException;

/** A mail delivery that did not complete. The message is written for the operator and never holds a credential. */
final class SmtpFailure extends RuntimeException {
	public function __construct(string $message, public readonly bool $retry = false) {
		parent::__construct($message);
	}
}
