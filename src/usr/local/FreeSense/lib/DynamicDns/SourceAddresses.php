<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns;

use Closure;
use DOMDocument;
use DOMXPath;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dns\ResolverInterfaces;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Gateways\GatewayGroup;
use FreeSense\Network\Gateways\GatewayGroups;
use FreeSense\Network\Gateways\GatewayMonitor;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\Network\Interfaces\StfTunnel;
use FreeSense\Network\Routing\RoutingLinks;
use FreeSense\Network\Routing\StaticRouting;
use FreeSense\Network\VirtualIp\CarpStatus;
use FreeSense\Network\VirtualIp\VirtualIps;
use Throwable;

/**
 * Which local address an update uses (the pinned get_request_source_address()): the interface's address, or for a gateway
 * group the address of its best member that is not down, or that member's virtual IP (only on the CARP master). A gateway
 * the monitor reports down gives no address.
 */
final class SourceAddresses {
	private ?InterfaceSnapshot $snapshot = null;
	/** @var ?array<string,string> gateway id => health */
	private ?array $health = null;

	/**
	 * @param ?Closure():InterfaceSnapshot $interfaces
	 * @param ?Closure(DOMDocument):array<string,string> $gatewayHealth gateway id => monitor health
	 * @param ?Closure(DOMDocument,string):bool $standby whether a `_vip<id>` is a CARP address this node does not hold
	 */
	public function __construct(private readonly ?Closure $interfaces = null, private readonly ?Closure $gatewayHealth = null,
		private readonly ?Closure $standby = null, private readonly ?ConfigurationStore $store = null) {}

	/** @param ?int $family 4, 6, or null for the System address preference */
	public function resolve(DOMDocument $document, string $interface, ?int $family): SourceAddress {
		$interface = DynamicDnsClient::bare($interface);
		if ($family === null) {
			$preferIpv4 = (new DOMXPath($document))->query('/freesense/system/prefer_ipv4')->length > 0;
			$first = $this->resolve($document, $interface, $preferIpv4 ? 4 : 6);
			return $first->address !== null ? $first : $this->resolve($document, $interface, $preferIpv4 ? 6 : 4);
		}
		try {
			$vip = null;
			$role = $interface;
			if (str_starts_with($interface, '_vip')) {
				$vip = substr($interface, 4);
				$role = VirtualIps::choices($document)[$vip]['role'] ?? null;
				if ($role === null) return SourceAddress::unavailable('The virtual IP no longer exists.');
			} elseif (!isset(InterfaceBinding::selectableBindings($document)[$interface])) {
				$member = $this->groupMember($document, $interface, $family);
				if ($member === null) return SourceAddress::unavailable('No gateway of the group is online.');
				[$role, $vip] = $member;
			}
			if ($this->down($document, $role . $family)) return SourceAddress::unavailable('The gateway is not online.', $role);
			if ($vip !== null) {
				$standby = $this->standby ?? static fn(DOMDocument $doc, string $selection): bool => (new CarpStatus())->standby($doc, $selection);
				if ($standby($document, '_vip' . $vip)) return SourceAddress::unavailable('This node is not the CARP master.', $role);
				$address = VirtualIps::choices($document)[$vip]['address'] ?? null;
				return $address !== null && str_contains($address, ':') === ($family === 6)
					? SourceAddress::of($address, $role) : SourceAddress::unavailable('No IP address for the interface.', $role);
			}
			$snapshot = $this->snapshot();
			foreach (ResolverInterfaces::addresses($document, $role, $snapshot, true) as $row) {
				if (str_contains($row['address'], ':') === ($family === 6)) return SourceAddress::of($row['address'], $role);
			}
			// A 6rd or 6to4 address lives on the tunnel device of the interface.
			if ($family === 6) {
				foreach ($snapshot->devices[StfTunnel::deviceFor($role)]['inet6'] ?? [] as $row) {
					if (!str_starts_with(strtolower($row['address']), 'fe80')) return SourceAddress::of($row['address'], $role);
				}
			}
			return SourceAddress::unavailable('No IP address for the interface.', $role);
		} catch (Throwable) {
			return SourceAddress::unavailable('The interface address could not be read.');
		}
	}

	/** @return ?array{0:string,1:?string} role and virtual IP id of the member to use */
	private function groupMember(DOMDocument $document, string $name, int $family): ?array {
		$group = array_find(GatewayGroups::entries($document), static fn(GatewayGroup $group): bool => $group->name === $name);
		if ($group === null) return null;
		$roles = [];
		try {
			foreach (RoutingLinks::fromDocument($document)->defaults as $id => $gateway) $roles[$id] = $gateway['role'];
		} catch (Throwable) {
			// Only the static gateways remain.
		}
		foreach (StaticRouting::definitions($document)['gateways'] as $gateway) $roles[$gateway['id']] = $gateway['role'];
		$members = $group->members;
		usort($members, static fn(array $a, array $b): int => $a['tier'] <=> $b['tier']);
		$avoid = ['down', 'forced_down', ...(str_contains($group->trigger, 'loss') ? ['high_loss'] : []),
			...(str_contains($group->trigger, 'latency') ? ['high_latency'] : [])];
		foreach ($members as $member) {
			$id = $member['gateway'];
			if (isset($roles[$id]) && !in_array($this->health($document)[$id] ?? '', $avoid, true)) {
				return [$roles[$id], $member['vip'] ?? null];
			}
		}
		return null;
	}

	private function down(DOMDocument $document, string $gateway): bool {
		return in_array($this->health($document)[$gateway] ?? '', ['down', 'forced_down'], true);
	}

	/** @return array<string,string> */
	private function health(DOMDocument $document): array {
		if ($this->health !== null) return $this->health;
		try {
			if ($this->gatewayHealth !== null) return $this->health = ($this->gatewayHealth)($document);
			if ($this->store === null) return $this->health = [];
			return $this->health = array_map(static fn(array $input): string => $input['health'],
				(new GatewayMonitor($this->store))->groupInputs($document, time()));
		} catch (Throwable) {
			// Without monitor data every gateway counts as usable, as before the monitor starts.
			return $this->health = [];
		}
	}

	private function snapshot(): InterfaceSnapshot {
		return $this->snapshot ??= $this->interfaces !== null ? ($this->interfaces)() : (new SnapshotCollector())->collect();
	}
}
