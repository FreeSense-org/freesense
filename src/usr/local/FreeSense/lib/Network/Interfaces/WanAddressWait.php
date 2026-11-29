<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Interfaces;

use Closure;
use DOMDocument;

/**
 * At boot the DHCP clients are started in the background, so a lease can arrive after the routing service begins. This waits,
 * bounded, until the DHCP WAN and a DHCP management interface (the WebUI listens on its address) have one, so services started
 * afterwards find them; static or absent interfaces need no wait. The firewall policy itself does not need the address.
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
		$devices = $wan === null || $wan[2] !== null ? [] : [$wan[0]];
		$configured = InterfaceAddresses::configured($doc);
		$management = $configured[ApplianceTopology::of($doc)->managementRole ?? ''] ?? null;
		if (($management['type'] ?? null) === 'dhcp') {
			$devices[] = $management['device'];
		}
		$devices = array_values(array_unique($devices));
		for ($waited = 0; !array_all($devices, $this->addressed); $waited++) {
			if ($waited >= $this->seconds) {
				return false;
			}
			($this->sleep)(1);
		}
		return true;
	}
}
