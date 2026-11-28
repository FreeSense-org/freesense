<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Console;

use DomainException;
use FreeSense\Firewall\Activation\PolicyActivation;

/* Operate on the generations displayed on the local serial or video console. */
final readonly class FirewallRecovery {
	/** @param ?\Closure(): string $createDefault Generates, loads and confirms the default policy; returns a console sentence. */
	public function __construct(private PolicyActivation $firewall, private ?\Closure $createDefault = null) {}

	/** One line for the overview, from a PolicyActivation status. */
	public static function summary(array $state): string {
		$pf = $state['native']['enabled'] ? 'PF enabled' : 'PF disabled';
		if ($state['pending_sha256'] !== null) {
			return "$pf  Firewall change pending";
		}
		if ($state['last_confirmed_sha256'] === null) {
			return "$pf  No confirmed policy";
		}
		return $state['active_sha256'] === null ? "$pf  Confirmed policy not active"
			: "$pf  Policy " . substr($state['active_sha256'], 0, 12) . ' active and confirmed';
	}

	/** @param callable(string): ?string $ask Present a prompt and read one line from the physical terminal. */
	public function open(callable $ask): string {
		$state = $this->firewall->status();
		$active = $state['active_sha256'];
		$previous = $state['previous_sha256'];
		$pending = $state['pending_sha256'];
		$confirmed = $state['last_confirmed_sha256'];
		$native = $state['native'];
		$lines = ['Firewall policy', 'PF          ' . ($native['enabled'] ? 'enabled' : 'disabled')];
		foreach (['Configured' => $state['configured_sha256'], 'Active' => $active, 'Confirmed' => $confirmed,
			'Previous' => $previous, 'Pending' => $pending] as $label => $digest) {
			$lines[] = str_pad($label, 12) . ($digest === null ? 'none' : substr($digest, 0, 16));
		}
		if ($pending !== null || ($confirmed !== null && $active === null && !$native['enabled'] && $native['empty'])) {
			$action = 'RECOVER';
			$lines[] = $pending !== null ? 'Resume the interrupted firewall change.' : 'Restore the confirmed policy to the empty filter.';
		} elseif ($active !== null && $previous !== null) {
			$action = 'ROLLBACK';
			$lines[] = 'Activate the previous policy and keep the configured draft.';
		} elseif ($confirmed === null && $pending === null && $this->createDefault !== null) {
			$lines[] = 'No policy has been confirmed for recovery.';
			$lines[] = 'Type DEFAULT to confirm the default policy: LAN allowed to any, inbound WAN denied, automatic outbound NAT.';
			$lines[] = 'Press Enter to leave.';
			return $ask(implode("\n", $lines)) === 'DEFAULT' ? ($this->createDefault)() : 'Firewall change cancelled.';
		} else {
			$lines[] = $confirmed === null ? 'No policy has been confirmed for recovery.'
				: ($active === null ? 'PF differs from the recorded policy. Inspect it from maintenance login (8).'
					: 'The confirmed policy is active. This is the first saved generation.');
			return implode("\n", $lines);
		}
		$lines[] = "Type $action to continue, or press Enter to leave.";
		if ($ask(implode("\n", $lines)) !== $action) {
			return 'Firewall change cancelled.';
		}
		try {
			$result = $action === 'ROLLBACK' ? $this->firewall->rollback($active, $previous)
				: $this->firewall->recover($pending ?? $confirmed);
		} catch (DomainException) {
			return 'Firewall state changed or could not be reconciled. Reopen Administration tools to review it.';
		}
		return 'Active firewall policy ' . substr($result, 0, 16) . '.';
	}
}
