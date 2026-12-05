<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall;

use DOMDocument;
use DOMXPath;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\InterfaceGroups;
use FreeSense\Vpn\OpenVpn\TunnelMath;
use InvalidArgumentException;

/**
 * Rule sources and destinations that follow an interface instead of naming literal addresses: `self` (any address of the
 * firewall), `network:<role>` (the networks of the interface) and `address:<role>` (its own address, without aliases).
 * A saved rule keeps the role; a compiled generation holds the native PF form for the device assigned at that moment, which
 * PF keeps current when the addresses change.
 *
 * Rules alone also select `clients:pppoe` and `clients:l2tp` (the address pools of the enabled PPPoE servers and of the L2TP
 * server, as 1.2 lists them) and `network:group:<id>` (the networks of every member of an interface group). Translation
 * mappings do not take these, so stored() does not accept them; ruleOnly() does.
 */
final class InterfaceSelectors {
	private const string STORED = '/\A(network|address):(wan|lan|opt[1-9][0-9]{0,28})\z/';
	private const string RULE_ONLY = '/\A(?:clients:(pppoe|l2tp)|network:(group:[a-f0-9]{32}))\z/';
	private const string DYNAMIC = '\([a-z][a-z0-9_.]{0,14}:(?:network|0)\)';
	private const string POOL = '(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}/[0-9]{1,2})';
	private const string NATIVE = '#\A(?:\((?:self|[a-z][a-z0-9_.]{0,14}:(?:network|0))\)|\{ (?:' . self::DYNAMIC . '(?:, ' . self::DYNAMIC . ')*|'
		. self::POOL . '(?:, ' . self::POOL . ')*) \})\z#';

	public static function stored(mixed $value): bool {
		return is_string($value) && ($value === 'self' || preg_match(self::STORED, $value) === 1);
	}

	/** A selector only rules take: PPPoE or L2TP clients, or the networks of an interface group. */
	public static function ruleOnly(mixed $value): bool {
		return is_string($value) && preg_match(self::RULE_ONLY, $value) === 1;
	}

	/** Client pools are IPv4 networks: an IPv6 rule cannot match them. */
	public static function ipv4Only(mixed $value): bool {
		return is_string($value) && str_starts_with($value, 'clients:');
	}

	public static function native(mixed $value): bool {
		return is_string($value) && preg_match(self::NATIVE, $value) === 1;
	}

	/** Rule records with every interface selector replaced by its native form; other values are returned unchanged. */
	public static function resolve(DOMDocument $doc, array $records): array {
		foreach ($records as $index => $record) {
			foreach (['source', 'destination'] as $side) {
				$value = is_array($record) ? ($record[$side] ?? null) : null;
				if (self::ruleOnly($value)) {
					$records[$index][$side] = self::resolveRuleOnly($doc, $value);
					continue;
				}
				if (!self::stored($value)) {
					continue;
				}
				if ($value === 'self') {
					$records[$index][$side] = '(self)';
					continue;
				}
				preg_match(self::STORED, $value, $match);
				try {
					$device = InterfaceBinding::forRole($doc, $match[2])->device;
				} catch (InvalidArgumentException) {
					throw new InvalidArgumentException("A firewall rule refers to the {$match[2]} interface, which is not assigned.");
				}
				$records[$index][$side] = "($device:" . ($match[1] === 'network' ? 'network' : '0') . ')';
			}
		}
		return $records;
	}

	private static function resolveRuleOnly(DOMDocument $doc, string $value): string {
		preg_match(self::RULE_ONLY, $value, $match);
		if (($match[2] ?? '') !== '') {
			$group = array_find(InterfaceGroups::catalog($doc), static fn($candidate): bool => 'group:' . $candidate->id === $match[2]);
			if ($group === null) {
				throw new InvalidArgumentException('A firewall rule refers to an interface group that does not exist.');
			}
			$networks = [];
			foreach ($group->members as $role) {
				try {
					$networks[] = '(' . InterfaceBinding::forRole($doc, $role)->device . ':network)';
				} catch (InvalidArgumentException) {
					throw new InvalidArgumentException("A firewall rule refers to the interface group {$group->name}, whose member $role is not assigned.");
				}
			}
			if ($networks === []) {
				throw new InvalidArgumentException("A firewall rule refers to the interface group {$group->name}, which has no members.");
			}
			return '{ ' . implode(', ', $networks) . ' }';
		}
		$pools = self::pools($doc, $match[1]);
		if ($pools === []) {
			throw new InvalidArgumentException('A firewall rule refers to the ' . ($match[1] === 'pppoe' ? 'PPPoE' : 'L2TP') . ' clients, but no server of that kind is enabled.');
		}
		return '{ ' . implode(', ', $pools) . ' }';
	}

	/** @return list<string> the address pool networks of the enabled servers of one kind, as `network/bits` */
	private static function pools(DOMDocument $doc, string $kind): array {
		$path = new DOMXPath($doc);
		$servers = $kind === 'pppoe' ? $path->query('/*/pppoes/pppoe[mode="server"]') : $path->query('/*/l2tp[mode="server"]');
		$pools = [];
		foreach ($servers ?: [] as $server) {
			$remote = trim($path->evaluate('string(remoteip)', $server));
			$bits = trim($path->evaluate($kind === 'pppoe' ? 'string(pppoe_subnet)' : 'string(l2tp_subnet)', $server));
			if (filter_var($remote, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false && preg_match('/\A[0-9]{1,2}\z/', $bits) === 1 && (int)$bits <= 32) {
				$pools[TunnelMath::network($remote, (int)$bits) . '/' . $bits] = true;
			}
		}
		return array_keys($pools);
	}
}
