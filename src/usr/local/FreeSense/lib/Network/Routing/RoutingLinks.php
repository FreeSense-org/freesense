<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Routing;

use FreeSense\Network\Dhcp6\Dhcp6ClientSettings;
use FreeSense\Network\Dhcp6\Dhcp6Lease;
use FreeSense\Network\Gateways\DynamicGateway;
use FreeSense\Network\Gateways\DynamicGatewaySettings;
use FreeSense\Network\Interfaces\WanLease;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\LanAddress;
use FreeSense\Network\Interfaces\StaticIpv6;
use FreeSense\Network\Interfaces\StfTunnel;
use FreeSense\Network\IpLiteral;
use FreeSense\Network\Ppp\PppLink;
use FreeSense\Network\VirtualIp\VirtualIps;
use DOMDocument;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/** Derived static networks and default route owners used when reviewing additional routes. */
final readonly class RoutingLinks {
	private function __construct(public array $links, public array $defaults, private array $localAddresses,
		private array $dynamic = []) {}

	public static function fromDocument(DOMDocument $doc, ?Dhcp6Lease $leases = null): self {
		$links = $defaults = $dynamic = [];
		$static6 = StaticIpv6::fromDocument($doc);
		$dynamic6 = $static6 === null ? self::dynamicIpv6($doc, $leases ?? new Dhcp6Lease()) : [];
		foreach (InterfaceBinding::selectableBindings($doc) as $role=>$binding) {
			try {
				[$primary, $prefix] = $binding->configuredStaticIpv4();
				if ($prefix !== null) {
					$links[$role][4] = self::link($role, $binding->device, $primary, (int)$prefix, LanAddress::network("$primary/$prefix"));
				}
			} catch (InvalidArgumentException) {
				// DHCP, unnumbered and disabled IPv4 assignments provide no static next hop.
			}
			$primary6 = match ($role) {
				'lan' => $static6?->lan,
				'wan' => $static6?->wan,
				default => $binding->field('ipaddrv6'),
			};
			if (is_string($primary6) && $binding->field('subnetv6') === '64' && IpLiteral::parse("$primary6/64")?->isRoutedHost64()) {
				$links[$role][6] = self::link($role, $binding->device, inet_ntop(inet_pton($primary6)), 64, StaticIpv6::network($primary6));
			}
			$mode = $binding->field('ipaddr');
			if ($mode === 'dhcp') {
				[$dynamic[$role . '4'], $defaults[$role . '4']] = self::dhcpIpv4($doc, $role, $binding->device);
			}
			$ppp = self::pppIpv4($doc, $role, $binding);
			if ($ppp !== null) {
				// A PPP interface (D4): its point-to-point link and its dynamic gateway (1.2 "WAN_PPPOE", "OPT1_L2TP", ...) come from mpd5.
				$links[$role][4] = $ppp['link'];
				$defaults[$role . '4'] = $ppp['gateway'];
				$dynamic[$role . '4'] = ['gateway' => $ppp['link']['peer']] + array_diff_key($ppp['link'], ['peer' => true, 'network' => true]);
			} elseif (in_array($mode, PppLink::MODES, true)) {
				// The link is down: the gateway keeps its identity so that saved routes, groups and rules stay valid.
				[$dynamic[$role . '4'], $defaults[$role . '4']] = self::absentIpv4($doc, $role, $binding->device, $mode);
			}
			if (isset($dynamic6[$role])) {
				// A DHCPv6/SLAAC interface: its link and its system gateway (1.2 "WAN_DHCP6", "OPT1_SLAAC", ...) come from the client.
				$links[$role][6] = $dynamic6[$role]['link'];
				$defaults[$role . '6'] = $dynamic6[$role]['gateway'];
			}
			if ($binding->device === 'tun_wg0' && str_starts_with($role, 'opt') && class_exists(\FreeSense\Packages\WireGuard\Settings::class)) {
				foreach (\FreeSense\Packages\WireGuard\Settings::routingPrefixes($doc, $role) as $family=>$cidr) {
					[$address, $bits] = explode('/', $cidr);
					$network = $family === 4 ? LanAddress::network($cidr) : StaticIpv6::network($address);
					$links[$role][$family] = self::link($role, $binding->device, $address, (int)$bits, $network);
				}
			}
			if ($role === 'wan') {
				foreach ([4=>$binding->field('upstream4'),6=>$static6?->gateway] as $family=>$gateway) {
					if (isset($links['wan'][$family]) && is_string($gateway) && RouteGateway::validAddress($gateway)
						&& (IpLiteral::parse($gateway)->version() === $family)) {
						$defaults['wan'.$family] = ['id'=>'wan'.$family,'enabled'=>true, 'role'=>'wan','address'=>inet_ntop(inet_pton($gateway)),
							'name'=>'WAN default IPv'.$family] + DynamicGatewaySettings::wan($doc, $family);
					}
				}
			}
		}
		$local = array_column(VirtualIps::entries($doc), 'address');
		foreach ($links as $families) foreach ($families as $link) $local[] = $link['primary'];
		foreach ($dynamic as $link) if (DynamicGateway::resolved($link)) $local[] = $link['primary'];
		return new self($links, $defaults, array_values(array_unique($local)), $dynamic);
	}

	/** @return array{0:array,1:array} the binding and gateway row of a dynamic IPv4 interface without a next hop */
	private static function absentIpv4(DOMDocument $doc, string $role, string $device, string $mode): array {
		$name = DynamicGateway::ipv4Name($doc, $role, $mode);
		return [DynamicGateway::unresolved($role, $device, 4),
			['id' => $role . '4', 'enabled' => true, 'role' => $role, 'address' => '0.0.0.0', 'name' => $name, 'dynamic' => true]
				+ DynamicGatewaySettings::read($doc, $name) + ['description' => 'Interface ' . $name . ' Gateway']];
	}

	/** The dynamic gateway of a DHCP interface (1.2 "WAN_DHCP"): the router of its current lease. */
	private static function dhcpIpv4(DOMDocument $doc, string $role, string $device): array {
		[$link, $row] = self::absentIpv4($doc, $role, $device, 'dhcp');
		$lease = WanLease::current($device);
		if ($lease !== null) {
			$link = ['gateway' => $lease['gateway'], 'role' => $role, 'device' => $device, 'primary' => $lease['address'],
				'prefix' => $lease['prefix'], 'dynamic' => true];
			$row['address'] = $lease['gateway'];
		}
		return [$link, $row];
	}

	/**
	 * The dynamic IPv6 gateways of DHCPv6 and SLAAC interfaces, as 1.2 return_gateways_array() made them: named
	 * `<ROLE>_DHCP6` or `<ROLE>_SLAAC`, the router of the last advertisement as address (link-local, scoped to the interface)
	 * and as default monitor. Present once the client has seen a router; the link is the interface's DHCPv6 address /64.
	 * @return array<string,array{link:array,gateway:array}>
	 */
	public static function dynamicIpv6(DOMDocument $doc, Dhcp6Lease $leases): array {
		$result = [];
		foreach (Dhcp6ClientSettings::fromDocument($doc) as $client) {
			$lease = $leases->read($client->device);
			$router = $lease['router'] ?? null;
			if (!is_string($router) || filter_var($router, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) {
				continue;
			}
			$primary = null;
			foreach ($lease['addresses'] ?? [] as $address) {
				if (is_string($address) && IpLiteral::parse($address)?->isRoutedIpv6()) {
					$primary = $address;
					break;
				}
			}
			$network = $primary === null ? 'fe80::/64' : StaticIpv6::network($primary);
			$name = strtoupper($client->role) . ($client->mode === 'slaac' ? '_SLAAC' : '_DHCP6');
			$result[$client->role] = ['link' => self::link($client->role, $client->device, $primary ?? '::', $primary === null ? 64 : 128, $network) + ['dynamic' => true],
				'gateway' => ['id' => $client->role . '6', 'enabled' => true, 'role' => $client->role, 'address' => inet_ntop(inet_pton($router)),
					'name' => $name, 'dynamic' => true]
					+ DynamicGatewaySettings::read($doc, $name) + ['description' => 'Interface ' . $name . ' Gateway']];
		}
		$tunnels = new StfTunnel(directory: $leases->directory);
		foreach (StfTunnel::fromDocument($doc) as $tunnel) {
			// 6rd/6to4: the gateway is the border relay through the stf tunnel (1.2 WAN_6RD / WAN_6TO4), once the tunnel is up.
			$state = $tunnels->state($tunnel['role']);
			if ($state === null) {
				continue;
			}
			$name = strtoupper($tunnel['role']) . '_' . strtoupper($tunnel['type']);
			$result[$tunnel['role']] = ['link' => self::link($tunnel['role'], $state['device'], $state['address'], (int)$state['prefix'],
				StaticIpv6::network($state['router'])) + ['dynamic' => true],
				'gateway' => ['id' => $tunnel['role'] . '6', 'enabled' => true, 'role' => $tunnel['role'], 'address' => $state['router'],
					'name' => $name, 'dynamic' => true]
					+ DynamicGatewaySettings::read($doc, $name) + ['description' => 'Interface ' . $name . ' Gateway']];
		}
		return $result;
	}

	/**
	 * The dynamic IPv4 gateway of a PPP interface while its link is up: the peer address mpd5 reported (PppLink link state),
	 * named as 1.2 return_gateways_array() did (`<ROLE>_<TYPE>`), with the saved monitor settings of that name.
	 * @return array{link:array,gateway:array}|null
	 */
	public static function pppIpv4(DOMDocument $doc, string $role, InterfaceBinding $binding, ?PppLink $state = null): ?array {
		$mode = $binding->field('ipaddr');
		if (!in_array($mode, PppLink::MODES, true) || preg_match('/\A' . $mode . '[0-9]{1,4}\z/', $binding->device) !== 1) {
			return null;
		}
		$link = ($state ?? new PppLink())->linkState($binding->device);
		$local = $link['local'] ?? null;
		$remote = $link['remote'] ?? null;
		if (!is_string($local) || !is_string($remote) || filter_var($local, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false
			|| filter_var($remote, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false || $local === $remote) {
			return null;
		}
		$name = strtoupper($role) . '_' . strtoupper($mode);
		return ['link' => self::link($role, $binding->device, $local, 32, $remote . '/32') + ['dynamic' => true, 'peer' => $remote],
			'gateway' => ['id' => $role . '4', 'enabled' => true, 'role' => $role, 'address' => $remote, 'name' => $name, 'dynamic' => true]
				+ DynamicGatewaySettings::read($doc, $name) + ['description' => 'Interface ' . $name . ' Gateway']];
	}

	private static function link(string $role, string $device, string $primary, int $prefix, string $network): array {
		return compact('role','device','primary','prefix','network');
	}

	public function context(): array {
		return [$this->links,$this->defaults,$this->localAddresses,...($this->dynamic ? [$this->dynamic] : [])];
	}

	public function roles(): array {
		$result = [];
		foreach ($this->links as $role=>$families) $result[$role] = reset($families)['device'];
		return $result;
	}

	public function gateway(array $row): array {
		// A built-in dynamic IPv4 gateway: whatever the interface client provides now, possibly nothing.
		$id = $row['id'] ?? '';
		if (($row['dynamic'] ?? false) === true && isset($this->dynamic[$id])) return $this->dynamic[$id];
		$address = $row['address'];
		$ip = IpLiteral::parse($address);
		$family = $ip->version();
		$link = $this->links[$row['role']][$family] ?? null;
		if ($link === null) throw new InvalidField('role', 'Select an enabled interface with a static address of this family.');
		if (in_array($address, $this->localAddresses, true)) throw new InvalidField('address', 'The next hop belongs to this firewall.');
		$linkLocal = $family === 6 && !$ip->isRoutedIpv6();
		if (isset($link['peer'])) {
			// A PPP link has exactly one next hop: its current peer.
			if ($address !== $link['peer']) throw new InvalidField('address', 'The next hop of a PPP link is its peer address.');
			unset($link['network'], $link['peer']);
			return ['gateway'=>$address] + $link;
		}
		// A /32 interface has no other host on its subnet, so its IPv4 next hop is always non-local.
		$nonlocal = ($row['nonlocal'] ?? false) === true || ($family === 4 && $link['prefix'] === 32);
		if (!$linkLocal) {
			// "Use non-local gateway": the next hop is outside the interface subnet and gets a direct host route (IpDefaultRoute).
			$onLink = $nonlocal || ($family === 4 ? LanAddress::isHostOnNetwork($address, $link['network']) : StaticIpv6::network($address) === $link['network']);
			if (!$onLink) throw new InvalidField('address', 'Select a usable next hop on the assigned static subnet.');
			foreach ($this->links as $role=>$families) {
				if ($role !== $row['role'] && isset($families[$family]) && $ip->overlaps(IpLiteral::parse($families[$family]['network']))) {
					throw new InvalidField('address', 'The next hop also belongs to another connected interface.');
				}
			}
		}
		unset($link['network']);
		return ['gateway'=>$address] + $link + ($nonlocal ? ['nonlocal'=>true] : []);
	}

	/** A monitor address must be a remote host, never one of this firewall's own addresses. */
	public function requireNotLocal(string $address, string $field): void {
		if (in_array($address, $this->localAddresses, true)) throw new InvalidField($field, 'The monitor address belongs to this firewall.');
	}

	public function requireRemote(string $destination): void {
		$ip = IpLiteral::parse($destination);
		foreach ($this->links as $families) {
			$link = $families[$ip->version()] ?? null;
			if ($link !== null && $ip->prefix >= $link['prefix'] && $ip->overlaps(IpLiteral::parse($link['network']))) {
				throw new InvalidField('destination', 'The destination already belongs to a connected interface.');
			}
		}
	}
}
