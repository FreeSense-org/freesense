<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Gateways;

use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Config\XmlFields;

/**
 * A gateway whose next hop an interface client provides (DHCP, PPP, DHCPv6, SLAAC, 6rd, 6to4). Its identifier is the
 * interface role and the family (`wan4`, `opt16`). Approvals bind such a gateway to its interface only: the addresses
 * follow the lease or link. Without one the binding carries the unspecified address and is never routed to.
 */
final class DynamicGateway {
	public static function builtinId(string $id): bool {
		return preg_match('/\A(?:wan|lan|opt[1-9][0-9]{0,2})[46]\z/D', $id) === 1;
	}

	/** @return array{role:string,family:int} */
	public static function parts(string $id): array {
		return ['role' => substr($id, 0, -1), 'family' => (int)substr($id, -1)];
	}

	public static function unspecified(int $family): string {
		return $family === 6 ? '::' : '0.0.0.0';
	}

	/** The binding of an interface whose client has no next hop yet, in the key order of RoutingLinks::gateway(). */
	public static function unresolved(string $role, string $device, int $family): array {
		$address = self::unspecified($family);
		return ['gateway' => $address, 'role' => $role, 'device' => $device, 'primary' => $address, 'prefix' => 0, 'dynamic' => true];
	}

	public static function isDynamic(array $link): bool {
		return ($link['dynamic'] ?? false) === true;
	}

	public static function resolved(array $link): bool {
		return !in_array($link['gateway'], ['0.0.0.0', '::'], true);
	}

	/** The part of a binding an approval is about: all of a static link, only the interface of a dynamic one. */
	public static function stable(array $link): array {
		return !self::isDynamic($link) ? $link
			: self::unresolved($link['role'], $link['device'], str_contains($link['gateway'], ':') ? 6 : 4);
	}

	public static function same(?array $left, ?array $right): bool {
		return $left !== null && $right !== null && self::stable($left) === self::stable($right);
	}

	/** Map of `['link' => ...]` entries with every dynamic link reduced to its stable form, for approval digests. */
	public static function stableBindings(array $bindings): array {
		foreach ($bindings as &$entry) {
			$entry['link'] = self::stable($entry['link']);
		}
		return $bindings;
	}

	/** The saved 1.2 monitor item of an interface's dynamic gateway, which also carries its operator chosen name. */
	public static function savedName(DOMDocument $doc, string $role, int $family): ?string {
		foreach ((new DOMXPath($doc))->query('/freesense/gateways/gateway_item') as $item) {
			if (!$item instanceof DOMElement) continue;
			$text = static function (string $name) use ($item): string {
				$node = XmlFields::child($item, $name);
				return $node === null ? '' : XmlFields::text($node);
			};
			if ($text('interface') === $role && in_array($text('gateway'), ['dynamic', ''], true)
				&& ($text('ipprotocol') === 'inet6' ? 6 : 4) === $family && preg_match('/\A[A-Za-z0-9_]{1,31}\z/D', $text('name')) === 1) {
				return $text('name');
			}
		}
		return null;
	}

	/** The saved name, else the 1.2 automatic one: `<INTERFACE DESCRIPTION>_<TYPE>` (WAN_DHCP, WAN2_PPPOE, ...). */
	public static function ipv4Name(DOMDocument $doc, string $role, string $mode): string {
		$saved = self::savedName($doc, $role, 4);
		if ($saved !== null) return $saved;
		$description = trim((new DOMXPath($doc))->evaluate('string(/freesense/interfaces/' . $role . '/descr)'));
		$base = preg_match('/\A[A-Za-z0-9_]{1,24}\z/D', $description) === 1 ? $description : $role;
		return strtoupper($base . '_' . $mode);
	}
}
