<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Nic;

/** The resolved offloads of one adapter and the profile they came from. */
final readonly class EffectiveSettings {
	/** @param array<string,string> $offloads setting => on|off */
	public function __construct(public NicProfile $profile, public array $offloads) {}
}
