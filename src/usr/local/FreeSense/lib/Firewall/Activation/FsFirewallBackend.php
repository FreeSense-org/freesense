<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Activation;

/** Native operations required by FreeSense policy activation under the writer lock. */
interface FsFirewallBackend {
	public function inspect(): array;
	/** Pass the native fingerprint and a one-use load(expectedBefore, enable, durablePredecessor) callback for this preparation. */
	public function withPrepared(SavedCandidate $candidate, callable $operation): mixed;

	/** After loading the replacement, retire only states created by the old approved DHCP-return generation. */
	public function retireLeaseStates(SavedCandidate $previous, array $effectiveNative): void;

	/** End the states a scheduled pass rule created (1.2 `pfctl -M -k label`); returns how many. */
	public function retireScheduleStates(string $label): int;

	/** Prepare only the derived closed form of the exact, already active open generation. */
	public function withPreparedWithdrawal(SavedCandidate $approvedOpen, array $expectedOpen, callable $operation): mixed;
}
