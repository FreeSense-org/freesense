<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ha;

use Closure;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Notifications\Notice;
use FreeSense\Notifications\NoticeInbox;
use FreeSense\Notifications\Severity;
use Throwable;

/**
 * The lockout guard of a received firewall policy: after activating it, the sender has to reach this node once more over a
 * new connection. Without that confirmation the previous policy is put back, so a received rule set cannot cut off the
 * synchronization or management path for good.
 */
final readonly class HaStandbyWatch {
	public const string RESTORED = 'The sending firewall could not reach this firewall after the new policy was activated, so the previous policy was restored.';
	public const string NOT_RESTORED = 'The sending firewall could not reach this firewall after the new policy was activated, and the previous policy could not be restored.';

	/** @param ?Closure(Notice):void $notify */
	public function __construct(private HaPolicyGate $gate, private HaStandbyState $state = new HaStandbyState(), private ?Closure $notify = null) {}

	public static function standard(ConfigurationStore $store): self {
		return new self(FirewallPolicyGate::standard($store));
	}

	/** The sender reached this node with the activated generation. False when nothing waits for that digest. */
	public function confirm(string $sha): bool {
		$verify = $this->state->read()['verify'];
		if ($verify === null || !hash_equals($verify['sha'], $sha)) {
			return false;
		}
		$this->state->write(['verify' => null]);
		return true;
	}

	/** Run each minute. @return ?string what happened, null when nothing was due */
	public function expire(int $now): ?string {
		$record = $this->state->read();
		$verify = $record['verify'];
		if ($verify === null || $now < $verify['deadline']) {
			return null;
		}
		$changes = ['verify' => null];
		try {
			// A policy applied here in the meantime replaced the received one: nothing is left to take back. Schedule, gateway
			// and name refreshes change the running generation but keep what a rollback restores.
			$running = $this->gate->state();
			if ($running['active'] === null || $running['previous'] !== $verify['previous']) {
				$this->state->write($changes);
				return null;
			}
			$this->gate->rollback($running['active'], (string)$verify['previous']);
			$fingerprint = $this->gate->state()['fingerprint'];
			$changes += ['refused' => $fingerprint, 'syncDraft' => $fingerprint];
			$message = self::RESTORED;
		} catch (Throwable) {
			$message = self::NOT_RESTORED;
		}
		$changes['results'] = array_fill_keys($verify['flags'], ['state' => HaSyncApplier::FAILED, 'message' => $message]) + $record['results'];
		$this->state->write($changes);
		try {
			($this->notify ?? static function (Notice $notice): void {
				NoticeInbox::standard()->add($notice);
			})(Notice::create(Severity::Critical, 'Configuration sync: firewall policy rolled back', $message, $now, 'ha'));
		} catch (Throwable) {
			// The standby state and the log line below still record it.
		}
		return $message;
	}
}
