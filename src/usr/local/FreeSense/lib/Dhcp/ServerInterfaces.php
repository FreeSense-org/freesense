<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

use DOMDocument;
use DOMXPath;
use FreeSense\Network\Interfaces\InterfaceBinding;
use InvalidArgumentException;

/**
 * The interfaces the DHCPv4 Server serves: as the pinned services_dhcp.php, every enabled interface with a static IPv4 address
 * and a subnet large enough for clients. Only internal LAN and OPT interfaces (VLANs included) qualify: never the WAN, an
 * interface with an upstream gateway or a routed tunnel.
 */
final class ServerInterfaces {
	/** @return array<string,array{interface:string,device:string,label:string,address:string,prefix:string,cidr:string}> role => facts, LAN first */
	public static function offered(DOMDocument $doc): array {
		$result = [];
		foreach (InterfaceBinding::selectableInternalBindings($doc) as $role => $binding) {
			// Kea subnet IDs come from the role number (Scope::id()).
			if (strlen($role) > 12) {
				continue;
			}
			try {
				[$address, $prefix] = $binding->configuredStaticIpv4();
			} catch (InvalidArgumentException) {
				continue;
			}
			if ((int)$prefix > 30) {
				continue;
			}
			$result[$role] = ['interface' => $role, 'device' => $binding->device, 'label' => self::label($doc, $role),
				'address' => $address, 'prefix' => (string)$prefix, 'cidr' => "$address/$prefix"];
		}
		uksort($result, static fn(string $a, string $b): int => Scope::id($a) <=> Scope::id($b));
		return $result;
	}

	public static function label(DOMDocument $doc, string $role): string {
		if (!InterfaceBinding::validInternalRole($role)) {
			throw new InvalidArgumentException('The DHCP server is not offered on this interface.');
		}
		$name = trim((string)(new DOMXPath($doc))->evaluate("string(/freesense/interfaces/$role/descr)"));
		return $name !== '' ? $name : strtoupper($role);
	}
}
