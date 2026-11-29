<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Interfaces;

/** Interfaces > VLANs: the read operation. */
final readonly class VlanPage extends DevicePage {
	public const string KIND = 'vlan';
}
