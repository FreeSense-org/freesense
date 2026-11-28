<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Accounts;

use RuntimeException;

/** An AccountGuard rule (or a missing page grant) refused the change; the WebUI maps it to FormError(status, code, message). */
final class AccountRefused extends RuntimeException {
	public function __construct(public readonly Refusal $refusal) {
		parent::__construct($refusal->message);
	}

	public function status(): int {
		return $this->refusal->status;
	}
}
