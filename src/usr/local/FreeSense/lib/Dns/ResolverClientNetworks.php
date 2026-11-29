<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dns;

use DOMDocument;
use DOMXPath;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\Network\IpLiteral;
use FreeSense\Network\Routing\StaticRouting;
use FreeSense\Network\VirtualIp\VirtualIps;
use FreeSense\Vpn\Ipsec\IpsecSection;
use FreeSense\Vpn\OpenVpn\OpenVpnSection;
use FreeSense\Vpn\OpenVpn\TunnelMath;
use DomainException;
use InvalidArgumentException;

/**
 * The networks the automatic access control allows (pinned unbound_acls_config()): IPv4 of every internal interface with its
 * virtual IP and private static route networks, IPv6 of the selected internal interfaces and their routes, and the VPN client
 * networks. An interface with an upstream gateway (every WAN) is never allowed; everything not listed is refused.
 */
final class ResolverClientNetworks {
	/** @param list<string> $listen the selected "Network Interfaces" @return list<string> canonical networks */
	public static function allowed(DOMDocument $doc, array $listen, InterfaceSnapshot $snapshot, bool $ipv6): array {
		$networks = [];
		$add = static function (string $network) use (&$networks, $ipv6): void {
			$network = trim($network);
			if (str_contains($network, '/') && TunnelMath::isSubnet($network, $ipv6 ? null : 4) && !str_ends_with($network, '/0')) {
				$networks[TunnelMath::fix($network)] = true;
			}
		};
		$internal = InterfaceBinding::selectableInternalBindings($doc);
		$selected6 = [];
		foreach ($internal as $role => $binding) {
			$selected = in_array(ResolverInterfaces::ALL, $listen, true) || in_array($role, $listen, true);
			$address = $binding->field('ipaddr') ?? '';
			if (filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
				$add($address . '/' . $binding->field('subnet'));
			}
			foreach (VirtualIps::choices($doc, $role, 4) as $vip) {
				$add($vip['address'] . '/' . ($vip['subnet_bits'] ?? ''));
			}
			if (!$ipv6 || !$selected) {
				continue;
			}
			$selected6[] = $binding->device;
			$address = $binding->field('ipaddrv6') ?? '';
			if (filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
				$add($address . '/' . $binding->field('subnetv6'));
				continue;
			}
			foreach ($address === '' ? [] : $snapshot->devices[$binding->device]['inet6'] ?? [] as $row) {
				if (IpLiteral::parse($row['address'] ?? '')?->isRoutedIpv6() && isset($row['prefix'])) {
					$add($row['address'] . '/' . $row['prefix']);
				}
			}
		}
		self::routes($doc, array_map(static fn(InterfaceBinding $binding): string => $binding->device, array_values($internal)), $selected6, $add);
		self::vpn($doc, $add);
		return array_keys($networks);
	}

	/** @param callable(string):void $add */
	private static function routes(DOMDocument $doc, array $internal, array $selected6, callable $add): void {
		try {
			$routes = StaticRouting::approved($doc);
		} catch (InvalidArgumentException | DomainException) {
			// Routes that do not resolve are not routed either.
			return;
		}
		foreach ($routes as $route) {
			if (str_contains($route['destination'], ':')) {
				if (in_array($route['device'], $selected6, true)) {
					$add($route['destination']);
				}
			} elseif (in_array($route['device'], $internal, true) && filter_var(explode('/', $route['destination'])[0],
				FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE) === false) {
				$add($route['destination']);
			}
		}
	}

	/** @param callable(string):void $add */
	private static function vpn(DOMDocument $doc, callable $add): void {
		try {
			$openvpn = new OpenVpnSection($doc);
			foreach ([...$openvpn->entries('server'), ...$openvpn->entries('client')] as $entry) {
				if (!$entry->disabled()) {
					$add($entry->value('tunnel_network'));
					$add($entry->value('tunnel_networkv6'));
				}
			}
			$ipsec = new IpsecSection($doc);
			if ($ipsec->clientEnabled()) {
				$client = $ipsec->client();
				foreach ([['pool_address', 'pool_netbits'], ['pool_address_v6', 'pool_netbits_v6']] as [$address, $bits]) {
					$add(IpsecSection::str($client, $address) . '/' . IpsecSection::str($client, $bits));
				}
			}
		} catch (InvalidArgumentException | DomainException) {
			// A VPN section that does not read has no clients to answer.
		}
		$path = new DOMXPath($doc);
		foreach ($path->query('/freesense/pppoes/pppoe[mode="server"]') as $server) {
			$remote = trim($path->evaluate('string(remoteip)', $server));
			if (filter_var($remote, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false
				&& filter_var($remote, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE) === false) {
				$add($remote . '/' . trim($path->evaluate('string(pppoe_subnet)', $server)));
			}
		}
	}
}
