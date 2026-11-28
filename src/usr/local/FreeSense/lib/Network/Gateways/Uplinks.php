<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Gateways;

use FreeSense\Network\Interfaces\InterfaceBinding;
use DOMDocument;
use InvalidArgumentException;

/**
 * Which assigned interfaces are uplinks (1.2 interface_has_gateway): a DHCP or PPP IPv4 type, or a static one with an
 * upstream gateway. The WAN is also an uplink with a static address and no gateway yet, as before; a WAN without an IPv4
 * type is not. Outbound NAT translates the internal networks on every uplink.
 */
final readonly class Uplinks {
	private const array DYNAMIC = ['dhcp', 'pppoe', 'pptp', 'l2tp', 'ppp'];

	/** @return array<string,string> uplink role => device, WAN first */
	public static function devices(DOMDocument $doc): array {
		$uplinks = [];
		foreach (self::bindings($doc) as $role => $binding) {
			if (self::isUplink($role, $binding)) {
				$uplinks[$role] = $binding->device;
			}
		}
		return $uplinks;
	}

	/** @return array<string,string> role => IPv4 network of the internal (non-uplink) interfaces with a static address, LAN first */
	public static function internalNetworks(DOMDocument $doc): array {
		$networks = [];
		foreach (self::bindings($doc) as $role => $binding) {
			if (self::isUplink($role, $binding) || $role === 'wan') {
				continue;
			}
			try {
				$networks[$role] = $binding->configuredIpv4Network();
			} catch (InvalidArgumentException) {
				// No static IPv4 address: nothing to translate from this interface.
			}
		}
		return $networks;
	}

	private static function isUplink(string $role, InterfaceBinding $binding): bool {
		$address = trim($binding->field('ipaddr') ?? '');
		if ($address === 'none') {
			return false;
		}
		if (in_array($address, self::DYNAMIC, true)) {
			return true;
		}
		if ($role === 'wan') {
			return $address !== '';
		}
		return $address !== '' && (trim($binding->field('upstream4') ?? '') !== '' || trim($binding->field('gateway') ?? '') !== '');
	}

	/** @return array<string,InterfaceBinding> enabled assignments, WAN first, LAN second */
	private static function bindings(DOMDocument $doc): array {
		$bindings = InterfaceBinding::selectableBindings($doc);
		$order = array_filter(['wan' => $bindings['wan'] ?? null, 'lan' => $bindings['lan'] ?? null]);
		return $order + $bindings;
	}
}
