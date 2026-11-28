<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Automatic;

use FreeSense\Firewall\Aliases\AliasCatalog;
use DOMDocument;
use DOMXPath;
use FreeSense\Vpn\Ipsec\IpsecHost;
use FreeSense\Vpn\Ipsec\IpsecSection;
use FreeSense\Vpn\Ipsec\Selectors;
use FreeSense\Vpn\OpenVpn\ConfigWriter;
use FreeSense\Vpn\OpenVpn\InstanceContext;
use FreeSense\Vpn\OpenVpn\OpenVpnSection;
use FreeSense\Vpn\OpenVpn\TunnelMath;
use InvalidArgumentException;

/**
 * The networks reached through VPNs (pinned filter_get_vpns_list(), the `vpn_networks` / `negate_networks` tables): the IPsec
 * mobile client pools and the remote networks of enabled tunnel-mode phase 2 entries, the remote and tunnel networks of enabled
 * OpenVPN servers and clients (host/network aliases expanded) and the subnets of PPPoE servers. A policy-routed pass rule to
 * "any" gets a pass for these destinations first, without the gateway, so VPN traffic is not routed out of a WAN (1.2 "Disable
 * Negate rules" `system/disablenegate` turns this off). Pure; the list is part of the journaled policy (OpenVpnPolicy `negate`).
 */
final readonly class VpnNetworks {
	public const int MAX = 512;

	/** @return list<string> canonical IPv4 and IPv6 networks, in the pinned order, without duplicates and without the default routes */
	public static function fromDocument(DOMDocument $doc): array {
		$path = new DOMXPath($doc);
		if ($path->evaluate('boolean(/*/system/disablenegate)')) {
			return [];
		}
		$networks = [];
		$add = static function (string $network) use (&$networks): void {
			$network = trim($network);
			if (TunnelMath::isSubnet($network) && !in_array($network, ['0.0.0.0/0', '::/0'], true)) {
				$networks[TunnelMath::fix($network)] = true;
			}
		};
		self::ipsec($doc, $add);
		$aliases = self::aliases($doc);
		$writer = new ConfigWriter();
		$section = new OpenVpnSection($doc);
		foreach ([...$section->entries('client'), ...$section->entries('server')] as $entry) {
			if ($entry->disabled()) {
				continue;
			}
			foreach (['remote_network' => 4, 'remote_networkv6' => 6] as $field => $family) {
				foreach (array_filter(array_map('trim', explode(',', $entry->value($field)))) as $network) {
					foreach ($aliases[$network] ?? [$network] as $member) {
						if (TunnelMath::isSubnet($member, $family)) {
							$add($member);
						}
					}
				}
			}
			foreach (['tunnel_network' => 4, 'tunnel_networkv6' => 6] as $field => $family) {
				[$ip, $prefix] = $writer->tunnel($entry->value($field), new InstanceContext('vpns', aliases: $aliases));
				if ($ip !== '' && TunnelMath::isSubnet($ip . '/' . $prefix, $family)) {
					$add($ip . '/' . $prefix);
				}
			}
		}
		foreach ($path->query('/*/pppoes/pppoe[mode="server"]') ?: [] as $pppoe) {
			$remote = trim($path->evaluate('string(remoteip)', $pppoe));
			$bits = trim($path->evaluate('string(pppoe_subnet)', $pppoe));
			if (filter_var($remote, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false && preg_match('/\A[0-9]{1,2}\z/', $bits) === 1 && (int)$bits <= 32) {
				$add(TunnelMath::network($remote, (int)$bits) . '/' . $bits);
			}
		}
		return array_slice(array_keys($networks), 0, self::MAX);
	}

	/** @param callable(string):void $add */
	private static function ipsec(DOMDocument $doc, callable $add): void {
		try {
			$ipsec = new IpsecSection($doc);
			if (!$ipsec->enabled()) {
				return;
			}
			if ($ipsec->clientEnabled()) {
				$client = $ipsec->client();
				foreach ([['pool_address', 'pool_netbits'], ['pool_address_v6', 'pool_netbits_v6']] as [$address, $bits]) {
					if (IpsecSection::str($client, $address) !== '' && IpsecSection::str($client, $bits) !== '') {
						$add(IpsecSection::str($client, $address) . '/' . IpsecSection::str($client, $bits));
					}
				}
			}
			// Interface-typed identities need the live interface address; only address and network identities are listed here.
			$host = new class implements IpsecHost {
				public function address(string $interface, string $family): string { return ''; }
				public function subnet(string $interface, string $family): string { return ''; }
				public function resolve(string $host, string $family): string { return ''; }
				public function carpBackup(string $interface): bool { return false; }
				public function device(string $interface): string { return ''; }
				public function interfaces(): array { return []; }
			};
			foreach ($ipsec->phase2() as $phase2) {
				$mode = IpsecSection::str($phase2, 'mode');
				$remote = $phase2['remoteid'] ?? null;
				if (IpsecSection::flag($phase2, 'mobile') || $mode === 'transport' || IpsecSection::flag($phase2, 'disabled') || !is_array($remote)
					|| !in_array(IpsecSection::str($remote, 'type'), ['address', 'network'], true)) {
					continue;
				}
				$add(Selectors::cidr($remote, true, $mode, $host));
			}
		} catch (InvalidArgumentException | \DomainException) {
		}
	}

	/** @return array<string,list<string>> */
	private static function aliases(DOMDocument $doc): array {
		try {
			$draft = AliasCatalog::Addresses->draft($doc);
		} catch (InvalidArgumentException | \DomainException | \RuntimeException) {
			return [];
		}
		$definitions = array_column($draft['aliases'], 'members', 'name');
		$flatten = static function (string $name, array $seen) use (&$flatten, $definitions): array {
			$out = [];
			foreach ($definitions[$name] ?? [] as $member) {
				$member = (string)$member;
				if (isset($definitions[$member])) {
					if (!isset($seen[$member])) {
						array_push($out, ...$flatten($member, $seen + [$member => true]));
					}
				} elseif (TunnelMath::isSubnet($member)) {
					$out[] = $member;
				}
			}
			return $out;
		};
		$result = [];
		foreach (array_keys($definitions) as $name) {
			$result[(string)$name] = $flatten((string)$name, [(string)$name => true]);
		}
		return $result;
	}
}
