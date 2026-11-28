<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Networking;

/** A setting the running system holds natively: ask for its state, set it, and confirm the change. */
interface RuntimeSwitch {
	/** The running state, or null when it cannot be read or is in no recognised state. */
	public function current(): ?bool;

	/**
	 * Set the state, confirm it by reading it back, and leave the previous state in place when that fails.
	 * @throws \RuntimeException
	 */
	public function set(bool $on): void;
}
