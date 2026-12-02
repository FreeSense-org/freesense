<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Console;

use DomainException;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Tui\TextWidth;

/* Operate on the generations displayed on the local serial or video console. */
final readonly class FirewallRecovery {
	/** @param ?\Closure(): string $createDefault Generates, loads and confirms the default policy; returns a console sentence. */
	public function __construct(private PolicyActivation $firewall, private ?\Closure $createDefault = null, private ConsoleText $text = new ConsoleText()) {}

	/** One line for the overview, from a PolicyActivation status. */
	public static function summary(array $state, ConsoleText $text = new ConsoleText()): string {
		$pf = $state['native']['enabled'] ? $text->t('PF enabled') : $text->t('PF disabled');
		if ($state['pending_sha256'] !== null) {
			return "$pf  " . $text->t('Firewall change pending');
		}
		if ($state['last_confirmed_sha256'] === null) {
			return "$pf  " . $text->t('No confirmed policy');
		}
		return $state['active_sha256'] === null ? "$pf  " . $text->t('Confirmed policy not active')
			: "$pf  " . $text->t('Policy {id} active and confirmed', ['id' => substr($state['active_sha256'], 0, 12)]);
	}

	/** @param callable(string): ?string $ask Present a prompt and read one line from the physical terminal. */
	public function open(callable $ask): string {
		$state = $this->firewall->status();
		$active = $state['active_sha256'];
		$previous = $state['previous_sha256'];
		$pending = $state['pending_sha256'];
		$confirmed = $state['last_confirmed_sha256'];
		$native = $state['native'];
		$t = $this->text;
		$lines = [$t->t('Firewall policy'), TextWidth::pad($t->t('PF') . '  ', 12) . ($native['enabled'] ? $t->t('enabled') : $t->t('disabled'))];
		foreach ([$t->t('Configured') => $state['configured_sha256'], $t->t('Active') => $active, $t->t('Confirmed') => $confirmed,
			$t->t('Previous') => $previous, $t->t('Pending') => $pending] as $label => $digest) {
			$lines[] = TextWidth::pad($label . '  ', 12) . ($digest === null ? $t->t('none') : substr($digest, 0, 16));
		}
		if ($pending !== null || ($confirmed !== null && $active === null && !$native['enabled'] && $native['empty'])) {
			$action = 'RECOVER';
			$lines[] = $pending !== null ? $t->t('Resume the interrupted firewall change.') : $t->t('Restore the confirmed policy to the empty filter.');
		} elseif ($active !== null && $previous !== null) {
			$action = 'ROLLBACK';
			$lines[] = $t->t('Activate the previous policy and keep the configured draft.');
		} elseif ($confirmed === null && $pending === null && $this->createDefault !== null) {
			$lines[] = $t->t('No policy has been confirmed for recovery.');
			$lines[] = $t->t('Type {word} to confirm the default policy: LAN allowed to any, inbound WAN denied, automatic outbound NAT.', ['word' => 'DEFAULT']);
			$lines[] = $t->t('Press Enter to leave.');
			return $ask(implode("\n", $lines)) === 'DEFAULT' ? $t->message(($this->createDefault)()) : $t->t('Firewall change cancelled.');
		} else {
			$lines[] = $confirmed === null ? $t->t('No policy has been confirmed for recovery.')
				: ($active === null ? $t->t('PF differs from the recorded policy. Inspect it from maintenance login (8).')
					: $t->t('The confirmed policy is active. This is the first saved generation.'));
			return implode("\n", $lines);
		}
		$lines[] = $t->t('Type {word} to continue, or press Enter to leave.', ['word' => $action]);
		if ($ask(implode("\n", $lines)) !== $action) {
			return $t->t('Firewall change cancelled.');
		}
		try {
			$result = $action === 'ROLLBACK' ? $this->firewall->rollback($active, $previous)
				: $this->firewall->recover($pending ?? $confirmed);
		} catch (DomainException) {
			return $t->t('Firewall state changed or could not be reconciled. Reopen Administration tools to review it.');
		}
		return $t->t('Active firewall policy {id}.', ['id' => substr($result, 0, 16)]);
	}
}
