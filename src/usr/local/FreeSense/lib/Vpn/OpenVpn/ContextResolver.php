<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\OpenVpn;

use Closure;
use DOMDocument;
use DOMXPath;
use FreeSense\Firewall\Aliases\AliasCatalog;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use InvalidArgumentException;

/**
 * Resolve what an instance's configuration needs from the rest of the system: the local address of the selected
 * interface (or the selected virtual IP), the MTU of the assigned tunnel interface, the members of host and network
 * aliases named in network fields (hostnames are left out, see planning/openvpn.md), the DH parameter file, the current member
 * of a gateway group used as listen interface, the 6RD-tracked tunnel prefix and the DNS registration domain.
 */
final readonly class ContextResolver {
	public const array DH_LENGTHS = ['2048', '3072', '4096', '6144', '8192'];

	/** @param ?Closure(DOMDocument):array $gatewayHealth GatewayMonitor::groupInputs() for the gateway group members */
	public function __construct(private string $dhDirectory = InstanceContext::BASE, private ?Closure $gatewayHealth = null) {}

	public function resolve(OpenVpnEntry $entry, DOMDocument $document, InterfaceSnapshot $interfaces): InstanceContext {
		[$ipv4, $ipv6] = $this->localAddresses($entry, $document, $interfaces);
		$path = new DOMXPath($document);
		$mtu = null;
		foreach ($path->query('/*/interfaces/*[if=' . DOMXPath::quote($entry->device()) . ']') ?: [] as $assigned) {
			$value = trim($path->evaluate('string(mtu)', $assigned));
			if ($path->evaluate('boolean(enable)', $assigned) && preg_match('/\A[1-9][0-9]{2,4}\z/', $value) === 1) {
				$mtu = (int)$value;
			}
			break;
		}
		$dh = $entry->value('dh_length');
		$bridge4 = $bridgeMask = null;
		if ($entry->devMode() === 'tap' && $entry->on('serverbridge_dhcp')) {
			$bridge = $this->roleAddress($document, $interfaces, explode('|', $entry->value('serverbridge_interface'))[0]);
			if ($bridge !== null) {
				[$bridge4, $bridgeMask] = [$bridge['address'], TunnelMath::netmask($bridge['prefix'])];
			}
		}
		$learn = $entry->kind === 'server' && ClientRegistration::registers($entry) && ClientRegistration::wanted($document)
			? ClientRegistration::domain($document, $entry) : null;
		return new InstanceContext($entry->instance(), $ipv4, $ipv6, $mtu, $this->aliases($document), $learn,
			in_array($dh, self::DH_LENGTHS, true) ? $this->dhDirectory . '/dh-parameters.' . $dh : null,
			bridgeIpv4: $bridge4, bridgeMask: $bridgeMask, track6Prefix: $this->track6($entry, $document, $interfaces));
	}

	/** The /64 of a server whose IPv6 tunnel network tracks a 6RD interface (pinned generate_6rd_prefix(), prefix ID). */
	private function track6(OpenVpnEntry $entry, DOMDocument $document, InterfaceSnapshot $interfaces): ?string {
		$role = $entry->value('tunnel_track6_interface');
		if ($entry->kind !== 'server' || $entry->value('tunnel_networkv6_type') !== 'track6' || preg_match('/\A[a-z][a-z0-9_]{0,31}\z/', $role) !== 1) {
			return null;
		}
		$path = new DOMXPath($document);
		$prefix = trim($path->evaluate('string(/*/interfaces/' . $role . '/prefix-6rd)'));
		$length = trim($path->evaluate('string(/*/interfaces/' . $role . '/prefix-6rd-v4plen)'));
		$address = $this->roleAddress($document, $interfaces, $role);
		if ($prefix === '' || $address === null || preg_match('/\A[0-9]{1,2}\z/', $length) !== 1) {
			return null;
		}
		return TunnelMath::sixRdPrefix($prefix, $address['address'], (int)$length, $entry->value('tunnel_track6_prefix_id', '0'));
	}

	/** @return array{0:?string,1:?string} */
	private function localAddresses(OpenVpnEntry $entry, DOMDocument $document, InterfaceSnapshot $interfaces): array {
		$selected = $entry->value('ipaddr');
		$interface = $entry->value('interface');
		$v4 = filter_var($selected, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false ? $selected : null;
		$v6 = filter_var($selected, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false ? $selected : null;
		if ($interface === '' || $interface === 'any') {
			return [$v4, $v6];
		}
		if ($interface === 'lo0') {
			return [$v4 ?? '127.0.0.1', $v6 ?? '::1'];
		}
		if (GatewayGroupListen::isGroup($document, $interface)) {
			// A gateway group: the current member's interface and local address (pinned get_failover_interface()).
			$member = GatewayGroupListen::resolve($document, $interface, $this->gatewayHealth === null ? [] : ($this->gatewayHealth)($document));
			if ($member === null) {
				return [null, null];
			}
			$interface = $member['role'];
			$six = filter_var($member['address'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
			$v4 ??= $six ? null : $member['address'];
			$v6 ??= $six ? $member['address'] : null;
		}
		$device = $this->device($document, $interface);
		$facts = $device === null ? null : ($interfaces->devices[$device] ?? null);
		if ($v4 === null) {
			$v4 = self::first($facts['inet'] ?? [], false);
		}
		if ($v6 === null) {
			$v6 = self::first($facts['inet6'] ?? [], true);
		}
		return [$v4, $v6];
	}

	private function device(DOMDocument $document, string $role): ?string {
		if (preg_match('/\A[a-z][a-z0-9_]{0,31}\z/', $role) !== 1) {
			return null;
		}
		$device = trim((new DOMXPath($document))->evaluate('string(/*/interfaces/' . $role . '/if)'));
		return $device === '' ? null : $device;
	}

	/** @return array{address:string,prefix:int}|null */
	private function roleAddress(DOMDocument $document, InterfaceSnapshot $interfaces, string $role): ?array {
		$device = $this->device($document, $role);
		foreach ($device === null ? [] : $interfaces->devices[$device]['inet'] ?? [] as $address) {
			if (is_array($address) && is_string($address['address'] ?? null) && is_int($address['prefix'] ?? null)) {
				return ['address' => $address['address'], 'prefix' => $address['prefix']];
			}
		}
		return null;
	}

	private static function first(array $addresses, bool $global): ?string {
		foreach ($addresses as $address) {
			$value = is_array($address) ? ($address['address'] ?? null) : null;
			if (is_string($value) && (!$global || (!str_starts_with(strtolower($value), 'fe80') && !in_array('tentative', $address['flags'] ?? [], true)))) {
				return $value;
			}
		}
		return null;
	}

	/** @return array<string,list<string>> host and network alias name => member networks, nested aliases flattened */
	private function aliases(DOMDocument $document): array {
		try {
			$draft = AliasCatalog::Addresses->draft($document);
		} catch (InvalidArgumentException | \DomainException | \RuntimeException) {
			return [];
		}
		$definitions = [];
		foreach ($draft['aliases'] as $alias) {
			$definitions[$alias['name']] = $alias['members'];
		}
		$flatten = static function (string $name, array $seen) use (&$flatten, $definitions): array {
			$networks = [];
			foreach ($definitions[$name] ?? [] as $member) {
				$member = (string)$member;
				if (isset($definitions[$member])) {
					if (!isset($seen[$member])) {
						array_push($networks, ...$flatten($member, $seen + [$member => true]));
					}
				} elseif (TunnelMath::isSubnet($member)) {
					$networks[] = TunnelMath::fix($member);
				} elseif (filter_var($member, FILTER_VALIDATE_IP) !== false) {
					$networks[] = $member . (str_contains($member, ':') ? '/128' : '/32');
				}
			}
			return $networks;
		};
		$result = [];
		foreach (array_keys($definitions) as $name) {
			$result[$name] = $flatten($name, [$name => true]);
		}
		return $result;
	}
}
