<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Tui;

/* A source of key presses. Named keys: up down left right home end enter esc tab backspace delete. A typed character is returned as itself. */
interface Keyboard {
	/** @throws \RuntimeException when input ends */
	public function read(): string;

	/** The next key, or null when none arrives within $seconds. */
	public function poll(float $seconds): ?string;

	/** Whether a key is already waiting, so the screen can skip repainting a frame nobody will see. */
	public function pending(): bool;
}
