<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

/** The outcome of one native apply step and whether reading the result back confirmed it. */
final readonly class ApplyStep {
	public function __construct(public string $step, public bool $ok, public string $detail) {}

	public function record(): array {
		return ['step' => $this->step, 'ok' => $this->ok, 'detail' => $this->detail];
	}
}
