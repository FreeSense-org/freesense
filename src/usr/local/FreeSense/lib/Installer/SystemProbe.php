<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Installer;

/* What the machine offers: installable disks, network devices and how it booted. */
interface SystemProbe {
	/** @return array<string, array{bytes: int, model: string}> disks that are not the installer medium and have nothing mounted */
	public function disks(): array;

	/** @return list<string> Ethernet-like network devices */
	public function nics(): array;

	/** @return string uefi or bios */
	public function firmware(): string;
}
