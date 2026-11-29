<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Activation;

use Closure;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use FreeSense\Notifications\Notice;
use FreeSense\Notifications\NoticeInbox;
use FreeSense\Notifications\Severity;
use Throwable;

/**
 * The per-minute run that makes firewall schedules follow the clock (1.2 `rc.filter_configure_sync` from cron). It asks the
 * activation engine to switch the confirmed generation, so the boot, a changed clock or time zone and a missed run are all
 * the same case: the phase of now differs from the loaded one.
 *
 * Fail closed: when a window has closed (or a block window has opened) and the switch cannot be loaded, the running rules
 * would stay more permissive than approved. Then the fallback of the boot guard replaces them, and each later run tries to
 * restore the confirmed generation in its current phase.
 */
final readonly class ScheduleEnforcer {
	private const string MARKER = 'firewall-schedule-fallback';

	/** @param ?Closure(Notice): void $notify */
	public function __construct(private ConfigurationStore $store, private PolicyActivation $firewall, private FallbackFirewall $fallback,
		private ?Closure $notify = null) {}

	public static function forStore(ConfigurationStore $store): self {
		return new self($store, PolicyActivation::forStore($store), new FallbackFirewall($store->directory));
	}

	/** @return array{state: 'idle'|'current'|'restored'|'fallback'|'deferred'|'failed', message: string} */
	public function run(): array {
		if (is_file($this->marker())) {
			return $this->leaveFallback();
		}
		try {
			try {
				$sha = $this->firewall->reconcileSchedules();
			} catch (ActivationConflict $conflict) {
				// An interrupted operation is finished first; anything else that differs is the boot guard's and the operator's.
				if ($this->firewall->status()['pending_sha256'] === null) throw $conflict;
				$this->firewall->recover();
				$sha = $this->firewall->reconcileSchedules();
			}
			return $sha === null ? ['state' => 'idle', 'message' => 'The confirmed firewall policy has no schedules.']
				: ['state' => 'current', 'message' => 'The firewall rules follow their schedules.'];
		} catch (Throwable $error) {
			return $this->failed($error);
		}
	}

	private function failed(Throwable $error): array {
		try {
			$overdue = $this->firewall->scheduleOverdue();
		} catch (Throwable) {
			$overdue = false;
		}
		if (!$overdue) {
			syslog(LOG_WARNING, 'FreeSense firewall: schedules were not checked: ' . $error->getMessage());
			return ['state' => 'deferred', 'message' => $error->getMessage()];
		}
		try {
			$this->fallback->activate($this->store);
			PrivateFile::replace($this->marker(), (string)time());
			$this->firewall->endScheduleStates();
		} catch (Throwable $failure) {
			$message = 'A firewall schedule could not be switched and the fail-closed fallback failed: ' . $failure->getMessage();
			$this->notice(Severity::Critical, 'Firewall schedule not enforced', $message);
			return ['state' => 'failed', 'message' => $message];
		}
		$message = substr('A firewall schedule could not be switched. Everything is blocked except management from the LAN until the '
			. 'rules load again or a policy is applied. ' . $error->getMessage(), 0, 4000);
		$this->notice(Severity::Critical, 'Firewall fail-closed fallback active', $message);
		return ['state' => 'fallback', 'message' => $message];
	}

	private function leaveFallback(): array {
		try {
			// A policy applied by the operator in the meantime has replaced the fallback.
			if (!$this->fallback->recorded()) {
				$this->forget();
				$this->firewall->reconcileSchedules();
				return ['state' => 'current', 'message' => 'The firewall rules follow their schedules.'];
			}
			$this->firewall->recover();
			$this->forget();
		} catch (Throwable $error) {
			return ['state' => 'fallback', 'message' => $error->getMessage()];
		}
		$message = 'The confirmed firewall policy is loaded again in the current schedule phase.';
		$this->notice(Severity::Warning, 'Firewall rules restored', $message);
		return ['state' => 'restored', 'message' => $message];
	}

	private function marker(): string {
		return $this->store->directory . '/' . self::MARKER;
	}

	private function forget(): void {
		clearstatcache(true, $this->marker());
		if (is_file($this->marker())) unlink($this->marker());
	}

	private function notice(Severity $severity, string $subject, string $body): void {
		try {
			($this->notify ?? static function (Notice $notice): void {
				NoticeInbox::standard()->add($notice);
			})(Notice::create($severity, $subject, $body, time(), 'firewall'));
		} catch (Throwable) {
			// The syslog line below still records it.
		}
		syslog($severity === Severity::Warning ? LOG_WARNING : LOG_CRIT, "FreeSense firewall: $subject. $body");
	}
}
