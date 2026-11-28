<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Nic;

/** What the applier changes on one adapter, captured so a failed apply can put it back. */
final readonly class NicNativeState {
	/**
	 * @param list<string> $managed flag names the adapter reports and the applier manages
	 * @param list<string> $enabled the managed flags that are on
	 * @param array<string,string> $live live tuning setting => current value
	 */
	public function __construct(public string $device, public array $managed, public array $enabled, public ?int $mtu, public array $live) {}
}
