<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Interfaces;

use Closure;
use DOMDocument;

/**
 * At boot the WAN DHCP client is started in the background, so its lease can arrive after the routing service begins. This waits,
 * bounded, until the DHCP WAN has an address, so services started afterwards find the uplink; a static or absent WAN needs no wait.
 * The firewall policy itself does not need the address (OutboundNat translates to the device).
 */
final readonly class WanAddressWait {
	/**
	 * @param Closure(string): bool $addressed whether the device has an IPv4 address now
	 * @param Closure(int): void $sleep pauses for the given number of seconds
	 */
	public function __construct(private Closure $addressed, private Closure $sleep, private int $seconds = 45) {}

	/** True when no wait is needed or the address appeared in time. */
	public function await(DOMDocument $doc): bool {
		$wan = WanAddress::validatedSettings($doc);
		if ($wan === null || $wan[2] !== null) {
			return true;
		}
		for ($waited = 0; !($this->addressed)($wan[0]); $waited++) {
			if ($waited >= $this->seconds) {
				return false;
			}
			($this->sleep)(1);
		}
		return true;
	}
}
