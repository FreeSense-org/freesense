<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Networking;

use FreeSense\System\Sysctl\SysctlKernel;
use RuntimeException;

/**
 * Brings the running system in line with the Networking settings that have a native effect today (ARP logging and address
 * preference) and confirms each by reading it back. A failure puts back every switch this call changed. Settings used by a
 * service that is not part of 2.0 yet are only saved; NetworkingSettings::DEFERRED names them. Runs at save and at boot.
 */
final readonly class NetworkingApplier {
	public function __construct(private RuntimeSwitch $arp, private RuntimeSwitch $preference) {}

	public static function standard(): self {
		return new self(new ArpLogSuppression(new SysctlKernel()), new Ipv6AddressPreference());
	}

	/**
	 * @return list<string> the settings whose switch was changed
	 * @throws RuntimeException when a change was not confirmed
	 */
	public function apply(NetworkingSettings $settings): array {
		$changed = [];
		$done = [];
		try {
			foreach (['sharednet' => $this->arp, 'prefer_ipv4' => $this->preference] as $name => $switch) {
				$want = $settings->flag($name);
				$was = $switch->current();
				if ($was === $want) {
					continue;
				}
				$switch->set($want);
				$done[] = [$switch, $was];
				$changed[] = $name;
			}
		} catch (RuntimeException $failure) {
			foreach (array_reverse($done) as [$switch, $was]) {
				if ($was !== null) {
					try {
						$switch->set($was);
					} catch (RuntimeException) {
						// The first failure is the one reported.
					}
				}
			}
			throw $failure;
		}
		return $changed;
	}
}
