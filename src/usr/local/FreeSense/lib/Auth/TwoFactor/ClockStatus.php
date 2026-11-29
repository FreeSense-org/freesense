<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\TwoFactor;

use Closure;
use FreeSense\Auth\Accounts\AccountOs;
use Throwable;

/**
 * Whether ntpd reports a synchronised clock (leap indicator other than 3). Authenticator codes depend on the time. The
 * answer only warns: an unsynchronised clock never switches the second factor off.
 */
final readonly class ClockStatus {
	private Closure $run;

	public function __construct(?Closure $run = null) {
		$this->run = $run ?? AccountOs::probe(...);
	}

	/** null where it cannot be asked (not an appliance) */
	public function synchronised(): ?bool {
		try {
			$result = ($this->run)(['/usr/bin/ntpq', '-n', '-c', 'rv 0 leap'], null);
		} catch (Throwable) {
			return false;
		}
		if ($result === null) return null;
		// ntpq prints the leap indicator as two bits ("leap=00") or a number; 11 (3) means unsynchronised.
		return $result->exitCode === 0 && preg_match('/\bleap=(?:00|01|10|0|1|2)\b/', $result->stdout) === 1;
	}
}
