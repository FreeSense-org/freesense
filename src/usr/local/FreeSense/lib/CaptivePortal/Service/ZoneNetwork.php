<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\CaptivePortal\Service;

use DOMDocument;
use DOMXPath;
use FreeSense\CaptivePortal\PortalConfig;
use FreeSense\CaptivePortal\ZoneSettings;
use FreeSense\Network\Interfaces\InterfaceBinding;
use Throwable;

/**
 * The devices and IPv4 addresses of a zone's interfaces. An interface without a usable static address keeps its device in
 * the result, without addresses, so the firewall can still block it.
 */
final class ZoneNetwork {
	/** @return list<array{role:string,device:string,address:?string,prefix:int,virtual:list<string>}> */
	public static function interfaces(DOMDocument $doc, string $zone): array {
		$result = [];
		$path = new DOMXPath($doc);
		$bindings = InterfaceBinding::selectableBindings($doc);
		foreach (ZoneSettings::list(PortalConfig::zone($doc, $zone), 'interface') as $role) {
			$binding = $bindings[$role] ?? null;
			if ($binding === null) continue;
			$address = null;
			$prefix = 32;
			try {
				[$address, $prefix] = $binding->configuredStaticIpv4();
			} catch (Throwable) {
				// No static address: blocked, not skipped.
			}
			$virtual = [];
			foreach ($path->query('/freesense/virtualip/vip') as $vip) {
				$value = static fn(string $name): string => (string)$path->evaluate("string($name)", $vip);
				if ($value('interface') === $role && in_array($value('mode'), ['ipalias', 'carp'], true)
					&& filter_var($value('subnet'), FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
					$virtual[] = $value('subnet');
				}
			}
			$result[] = ['role' => $role, 'device' => $binding->device, 'address' => $address, 'prefix' => (int)$prefix, 'virtual' => $virtual];
		}
		return $result;
	}

	/** @return ?array{role:string,device:string,address:string,prefix:int,virtual:list<string>} the interface whose network holds the client */
	public static function holding(DOMDocument $doc, string $zone, string $ip): ?array {
		$client = filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false ? null : ip2long($ip);
		if ($client === null) return null;
		foreach (self::interfaces($doc, $zone) as $interface) {
			if ($interface['address'] === null) continue;
			$mask = -1 << (32 - $interface['prefix']);
			if (($client & $mask) === (ip2long($interface['address']) & $mask) && $ip !== $interface['address']) return $interface;
		}
		return null;
	}

	/**
	 * A zone reached through routers (MAC filtering off) accepts clients of any network on its interface; the first
	 * addressed interface then names the portal.
	 */
	public static function routed(DOMDocument $doc, string $zone): ?array {
		return array_find(self::interfaces($doc, $zone), static fn(array $interface): bool => $interface['address'] !== null);
	}

	/** @return array{http:int,https:int} the portal listener ports of a zone id */
	public static function ports(int $zoneId): array {
		return ['http' => 8000 + $zoneId, 'https' => 8001 + $zoneId];
	}
}
