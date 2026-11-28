<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\Ipsec;

/** The swanctl.conf text, the credential files it references and what the writer noticed while building it. */
final readonly class SwanctlPlan {
	/**
	 * @param array<string,array{content:string,mode:int}> $files absolute path => content and mode
	 * @param list<string> $vtiDevices VTI devices a connection uses (others are stale and removed)
	 * @param list<string> $log operator-facing notes (skipped entries), never secrets
	 */
	public function __construct(public string $text, public array $files, public array $vtiDevices, public bool $natRules, public array $log) {}
}
