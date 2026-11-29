<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Routing;

use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Firewall\Nat\OutboundNat;
use FreeSense\Network\Interfaces\ApplianceTopology;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\LanAddress;
use FreeSense\Network\Interfaces\WanAddress;
use FreeSense\Network\Interfaces\WanLease;
use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\SavedCandidate;
use Throwable;

/* Recover confirmed filtering before turning this network stack into an IPv4 router. */
final readonly class Ipv4Router {
	public function __construct(private PolicyActivation $firewall, private IpForwarding $switch,
		private SnapshotCollector $interfaces = new SnapshotCollector()) {}

	public function start(): string {
		try {
			if ($this->switch->enabled()) {
				$status = $this->firewall->status();
				if ($status['active_sha256'] === null || $status['pending_sha256'] !== null) {
					$this->switch->set(false);
				}
			}
			$digest = $this->firewall->recover();
			// Hold the writer lock across native readback, interface checks and the forwarding switch.
			$this->firewall->withConfirmed($digest, $this->enable(...));
			return $digest;
		} catch (Throwable $failure) {
			$this->switch->set(false);
			throw $failure;
		}
	}

	/** Reconcile a lease only against the existing, verified PF generation. */
	public function observeDhcp(string $device, Closure $ownsRouting): WanLease {
		try {
			$this->firewall->reconcileDhcp(withdraw: !$ownsRouting());
			return $this->firewall->withActive(function (DOMDocument $doc, SavedCandidate $confirmed) use ($device, $ownsRouting): WanLease {
				if (!$ownsRouting()) {
					throw new DomainException('The rc configuration no longer grants routing ownership.');
				}
				$wan = WanAddress::validatedSettings($doc);
				if ($wan === null || $wan[0] !== $device || $wan[1] !== 'dhcp') {
					throw new DomainException('The managed DHCP uplink assignment changed.');
				}
				return $this->enable($doc, $confirmed) ?? throw new DomainException('The DHCP lease is unavailable.');
			});
		} catch (Throwable $failure) {
			$this->switch->set(false);
			throw $failure;
		}
	}

	private function enable(DOMDocument $doc, SavedCandidate $confirmed): ?WanLease {
		// A single-interface appliance has no LAN; forwarding (VPN clients) still follows the confirmed policy.
		$lan = ApplianceTopology::of($doc)->lan($doc);
		$wan = InterfaceBinding::forRole($doc, 'wan');
		if ($confirmed->lanDevice !== $lan?->device
			|| ($confirmed->translation !== null && $confirmed->translation->device !== $wan->device)
			|| ($confirmed->dhcpDevice !== null && ($confirmed->dhcpDevice !== $wan->device
				|| $wan->field('upstream4') !== 'dhcp'))) {
			throw new DomainException('Assigned interfaces differ from the confirmed firewall policy.');
		}
		$devices = $this->interfaces->collect()->devices;
		$confirmed->oneToOne?->requireDevices($devices);
		if ($confirmed->forwards !== null) {
			$confirmed->forwards->requireAssignments($lan ?? throw new DomainException('Port forwards need a LAN interface.'), $wan);
			$confirmed->forwards->requireDevices($devices);
		}
		// A WAN without an IPv4 type (uplinks elsewhere) needs no address to route.
		$wanAddressed = trim($wan->field('ipaddr') ?? '') !== '' && trim($wan->field('ipaddr') ?? '') !== 'none';
		foreach (array_filter([$lan?->device, $wanAddressed ? $wan->device : null]) as $name) {
			$device = $devices[$name] ?? null;
			if (empty($device['inet']) || !in_array('UP', $device['flags'], true) || in_array('LOOPBACK', $device['flags'], true)) {
				throw new DomainException('IPv4 forwarding requires an up, addressed LAN and WAN.');
			}
		}
		$confirmed->multicast?->requireDevices($devices);
		$confirmed->broadcast?->requireDevices($devices);
		if ($confirmed->translation !== null && $confirmed->translation->network !== OutboundNat::LOOPBACK_NETWORK
			&& !LanAddress::hasSourceNetwork($devices[$lan?->device ?? '']['inet'] ?? [], $confirmed->translation->network)) {
			throw new DomainException('The confirmed NAT network differs from the live LAN.');
		}
		$lease = WanAddress::assertReady($doc, $devices);
		$this->switch->set(true);
		return $lease;
	}

}
