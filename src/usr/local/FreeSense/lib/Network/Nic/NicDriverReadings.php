<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Nic;

/** What one adapter's own sysctl tree reports: tuning controls, identity and hardware text. */
final readonly class NicDriverReadings {
	public function __construct(public DetectedTuning $tuning, public string $description, public string $location, public string $iflibVersion) {}
}
