<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Routing;

use FreeSense\Network\Interfaces\Ipv6Runtime;
use FreeSense\Network\Interfaces\StaticIpv6;
use DOMDocument;
use DomainException;
use FreeSense\Firewall\Activation\ActivationConflict;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\SavedCandidate;
use Throwable;

/**
 * IPv6 forwarding through the confirmed firewall generation. Static routing prepares and verifies its two /64 links here.
 * With a DHCPv6 or SLAAC WAN the addresses, prefix and default route belong to the DHCPv6 client (dhcpcd); forwarding then
 * needs only the current confirmed policy with the dynamic Neighbor Discovery and DHCPv6 client permits.
 */
final readonly class Ipv6Router {
	public function __construct(private PolicyActivation $firewall, private IpForwarding $switch,
		private Ipv6Runtime $runtime = new Ipv6Runtime()) {}

	/** Boot starts routing only for a configured IPv6 interface: static links, or a DHCPv6, SLAAC, tunnel or tracking type. */
	public static function wanted(DOMDocument $doc): bool {
		return StaticIpv6::fromDocument($doc) !== null
			|| (new \DOMXPath($doc))->query('/freesense/interfaces/*[enable][not(disabled)]/ipaddrv6[text()!="" and text()!="none"]')->length > 0;
	}

	public function start(): string {
		try {
			if ($this->switch->enabled()) {
				try {
					return $this->firewall->withActive(function (DOMDocument $doc, SavedCandidate $confirmed): string {
						$settings = $this->settings($doc, $confirmed);
						if ($settings !== null) {
							$this->runtime->verify($settings);
						}
						return hash('sha256', $confirmed->text);
					});
				} catch (ActivationConflict) {
					$this->switch->set(false);
				}
			}
			$digest = $this->firewall->recover();
			$this->firewall->withConfirmed($digest, function (DOMDocument $doc, SavedCandidate $confirmed): void {
				$settings = $this->settings($doc, $confirmed);
				if ($settings !== null) {
					$this->runtime->prepare($settings);
				}
				$this->switch->set(true);
			});
			return $digest;
		} catch (Throwable $failure) {
			$this->switch->set(false);
			throw $failure;
		}
	}

	/** The static links to prepare, or null when the confirmed policy carries the dynamic (DHCPv6 client) links. */
	private function settings(DOMDocument $doc, SavedCandidate $confirmed): ?StaticIpv6 {
		if ($confirmed->discovery === null || !$confirmed->matchesSavedPolicy($doc)) {
			throw new DomainException('IPv6 forwarding requires the current saved and confirmed Neighbor Discovery policy.');
		}
		if ($confirmed->discovery->dynamic()) {
			return null;
		}
		return StaticIpv6::fromDocument($doc) ?? throw new DomainException('Static IPv6 forwarding requires saved static IPv6 links.');
	}
}
