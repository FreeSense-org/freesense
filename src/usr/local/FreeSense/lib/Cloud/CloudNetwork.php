<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Cloud;

use FreeSense\Network\IpLiteral;

/**
 * The network description of a datasource, in the forms cloud-init hands over: OpenStack network data (`links`,
 * `networks`, `services`), network config version 1 (`config`, what Proxmox's Cloud-Init drive writes), version 2
 * (`ethernets`) or a plain `interfaces` list. cloud-init converts the ConfigDrive and OpenStack network data to version 1.
 * A description in no known form is refused: ignoring it would assign the roles by card order.
 */
final class CloudNetwork {
	private const int MAX_INTERFACES = 32;
	private const int MAX_ADDRESSES = 32;
	private const array DEFAULT_ROUTES = ['0.0.0.0/0', '::/0', 'default'];

	/** @return list<CloudInterface> */
	public static function interfaces(mixed $network): array {
		if ($network === null || $network === []) {
			return [];
		}
		if (!is_array($network)) {
			throw new InvalidMetadata('The network metadata is not an object.');
		}
		// A network-config file may put everything below a `network` key.
		if (is_array($network['network'] ?? null)) {
			$network = $network['network'];
		}
		if (array_diff_key($network, array_flip(['version', 'config', 'ethernets', 'interfaces', 'links', 'networks', 'services', 'renderer'])) !== []
			&& !isset($network['ethernets']) && !isset($network['interfaces']) && !isset($network['links']) && !isset($network['config'])) {
			throw new InvalidMetadata('The network metadata is in no known form.');
		}
		$records = match (true) {
			is_array($network['links'] ?? null) && is_array($network['networks'] ?? null) => self::openStack($network),
			is_array($network['interfaces'] ?? null) => $network['interfaces'],
			($network['version'] ?? null) === 1 => self::versionOne($network['config'] ?? null),
			default => self::ethernets($network['ethernets'] ?? []),
		};
		if (count($records) > self::MAX_INTERFACES) {
			throw new InvalidMetadata('The network metadata names too many interfaces.');
		}
		$result = $names = $macs = [];
		foreach ($records as $record) {
			$interface = self::interface($record);
			if (($interface->name !== null && isset($names[$interface->name])) || ($interface->mac !== null && isset($macs[$interface->mac]))) {
				throw new InvalidMetadata('The network metadata names an interface twice.');
			}
			$names[$interface->name ?? ''] = true;
			$macs[$interface->mac ?? ''] = true;
			$result[] = $interface;
		}
		return $result;
	}

	/** A MAC address as six two-digit groups; datasources may leave out leading zeros. */
	public static function mac(mixed $mac): string {
		$groups = is_string($mac) ? explode(':', str_replace('-', ':', $mac)) : [];
		if (count($groups) !== 6 || !array_all($groups, static fn(string $group): bool => preg_match('/\A[0-9a-fA-F]{1,2}\z/', $group) === 1)) {
			throw new InvalidMetadata('The network metadata holds an invalid MAC address.');
		}
		return implode(':', array_map(static fn(string $group): string => sprintf('%02x', hexdec($group)), $groups));
	}

	private static function interface(mixed $record): CloudInterface {
		if (!is_array($record)) {
			throw new InvalidMetadata('A network interface is not an object.');
		}
		$name = $record['name'] ?? null;
		if ($name !== null && (!is_string($name) || preg_match('/\A[A-Za-z0-9_.:-]{1,64}\z/', $name) !== 1)) {
			throw new InvalidMetadata('The network metadata holds an invalid interface name.');
		}
		$addresses = $record['addresses'] ?? [];
		$addresses = is_string($addresses) ? [$addresses] : $addresses;
		if (!is_array($addresses) || count($addresses) > self::MAX_ADDRESSES) {
			throw new InvalidMetadata('The interface addresses are not a list.');
		}
		$static = [];
		foreach ($addresses as $address) {
			$parsed = is_string($address) ? IpLiteral::parse($address) : null;
			if ($parsed === null || $parsed->prefix === null) {
				throw new InvalidMetadata('The network metadata holds an invalid address.');
			}
			$static[] = $address;
		}
		$mtu = $record['mtu'] ?? null;
		if ($mtu !== null && (!is_int($mtu) || $mtu < 576 || $mtu > 9216)) {
			throw new InvalidMetadata('The network metadata holds an invalid MTU.');
		}
		$gateway = static function (string $field, int $version) use ($record): ?string {
			$value = $record[$field] ?? null;
			if ($value === null || $value === '') {
				return null;
			}
			$parsed = is_string($value) ? IpLiteral::parse($value) : null;
			if ($parsed === null || $parsed->prefix !== null || $parsed->version() !== $version) {
				throw new InvalidMetadata('The network metadata holds an invalid gateway.');
			}
			return $value;
		};
		$gateway4 = $gateway('gateway4', 4);
		$gateway6 = $gateway('gateway6', 6);
		$dns = $record['nameservers']['addresses'] ?? $record['dns'] ?? [];
		if (!is_array($dns) || !array_all($dns, static fn(mixed $server): bool => is_string($server) && filter_var($server, FILTER_VALIDATE_IP) !== false)) {
			throw new InvalidMetadata('The network metadata holds an invalid name server.');
		}
		return new CloudInterface($name, isset($record['mac']) ? self::mac($record['mac']) : null, ($record['dhcp4'] ?? false) === true,
			($record['dhcp6'] ?? false) === true, ($record['slaac'] ?? $record['accept-ra'] ?? false) === true, $static, $gateway4, $gateway6,
			($record['default_route'] ?? false) === true, $mtu, array_values($dns));
	}

	/** @return list<array<string,mixed>> */
	private static function openStack(array $network): array {
		$links = [];
		foreach ($network['links'] as $link) {
			if (!is_array($link) || !is_string($link['id'] ?? null)) {
				throw new InvalidMetadata('An OpenStack network link is invalid.');
			}
			$links[$link['id']] = ['name' => $link['name'] ?? $link['id'], 'mac' => $link['ethernet_mac_address'] ?? null,
				'mtu' => $link['mtu'] ?? null, 'addresses' => []];
		}
		foreach ($network['networks'] as $entry) {
			$link = is_array($entry) ? ($entry['link'] ?? null) : null;
			if (!is_string($link) || !isset($links[$link])) {
				throw new InvalidMetadata('An OpenStack network names an unknown link.');
			}
			match ($type = $entry['type'] ?? '') {
				'ipv4_dhcp' => $links[$link]['dhcp4'] = true,
				'ipv6_dhcp' => $links[$link]['dhcp6'] = true,
				'ipv6_slaac' => $links[$link]['slaac'] = true,
				'ipv4', 'ipv6' => null,
				default => null,
			};
			if ($type !== 'ipv4' && $type !== 'ipv6') {
				continue;
			}
			$links[$link]['addresses'][] = ($entry['ip_address'] ?? '') . '/' . self::prefix($entry['netmask'] ?? null);
			if (($entry['gateway'] ?? '') !== '') {
				$links[$link][$type === 'ipv4' ? 'gateway4' : 'gateway6'] = $entry['gateway'];
				$links[$link]['default_route'] = true;
			}
		}
		$dns = [];
		foreach (is_array($network['services'] ?? null) ? $network['services'] : [] as $service) {
			if (is_array($service) && ($service['type'] ?? null) === 'dns') {
				$dns[] = $service['address'] ?? null;
			}
		}
		return array_values(array_map(static fn(array $link): array => $dns === [] ? $link : $link + ['dns' => $dns], $links));
	}

	/** A prefix length from a number or a netmask written as an address (IPv4 dotted, or IPv6 as OpenStack gives it). */
	private static function prefix(mixed $netmask): string {
		if (is_int($netmask) || (is_string($netmask) && ctype_digit($netmask))) {
			return (string)$netmask;
		}
		$packed = is_string($netmask) && filter_var($netmask, FILTER_VALIDATE_IP) !== false ? (string)inet_pton($netmask) : '';
		$bits = implode('', array_map(static fn(string $byte): string => sprintf('%08b', ord($byte)), $packed === '' ? [] : str_split($packed)));
		if (preg_match('/\A1*0*\z/', $bits) !== 1 || $bits === '') {
			throw new InvalidMetadata('A static network has an invalid netmask.');
		}
		return (string)substr_count($bits, '1');
	}

	/**
	 * Network config version 1: `physical` entries with their `subnets`, and `nameserver` entries. What cannot be set up
	 * as described (bonds, bridges, VLANs, a default route outside an interface) is refused, never partly applied.
	 * @return list<array<string,mixed>>
	 */
	private static function versionOne(mixed $config): array {
		if ($config === 'disabled' || $config === null) {
			return [];
		}
		if (!is_array($config) || count($config) > 2 * self::MAX_INTERFACES) {
			throw new InvalidMetadata('The network configuration is not a list.');
		}
		$records = $servers = [];
		foreach ($config as $entry) {
			if (!is_array($entry)) {
				throw new InvalidMetadata('A network configuration entry is not an object.');
			}
			switch ($entry['type'] ?? null) {
				case 'physical':
					$records[] = self::physical($entry);
					break;
				case 'nameserver':
					array_push($servers, ...self::listOf($entry['address'] ?? []));
					break;
				case 'loopback':
					break;
				case 'route':
					if (!self::isDefault($entry)) {
						break;
					}
					throw new InvalidMetadata('A default route outside an interface does not say which interface is the WAN.');
				default:
					throw new InvalidMetadata('The network configuration holds an unsupported entry type; only physical interfaces can be set up.');
			}
		}
		return array_map(static function (array $record) use ($servers): array {
			$record['dns'] = array_values(array_unique([...$record['dns'], ...$servers], SORT_REGULAR));
			return $record;
		}, $records);
	}

	/** @return array<string,mixed> */
	private static function physical(array $entry): array {
		$subnets = $entry['subnets'] ?? [];
		if (!is_array($subnets) || count($subnets) > self::MAX_ADDRESSES) {
			throw new InvalidMetadata('The interface subnets are not a list.');
		}
		if (($entry['name'] ?? null) === null && ($entry['mac_address'] ?? null) === null) {
			throw new InvalidMetadata('A physical interface has neither a name nor a MAC address.');
		}
		$record = ['name' => $entry['name'] ?? null, 'mac' => $entry['mac_address'] ?? null, 'mtu' => $entry['mtu'] ?? null, 'addresses' => [],
			'dns' => []];
		$gateway = static function (mixed $value) use (&$record): void {
			$parsed = is_string($value) ? IpLiteral::parse($value) : null;
			if ($parsed === null || $parsed->prefix !== null) {
				throw new InvalidMetadata('The network metadata holds an invalid gateway.');
			}
			$record[$parsed->version() === 4 ? 'gateway4' : 'gateway6'] = $value;
			$record['default_route'] = true;
		};
		foreach ($subnets as $subnet) {
			if (!is_array($subnet)) {
				throw new InvalidMetadata('A subnet is not an object.');
			}
			$record['mtu'] ??= $subnet['mtu'] ?? null;
			array_push($record['dns'], ...self::listOf($subnet['dns_nameservers'] ?? []));
			switch ($subnet['type'] ?? null) {
				case 'dhcp':
				case 'dhcp4':
					$record['dhcp4'] = true;
					break;
				case 'dhcp6':
				case 'ipv6_dhcpv6-stateful':
					$record['dhcp6'] = true;
					break;
				case 'ipv6_slaac':
				case 'ipv6_dhcpv6-stateless':
					$record['slaac'] = true;
					break;
				case 'static':
				case 'static4':
				case 'static6':
					$address = $subnet['address'] ?? null;
					if (!is_string($address)) {
						throw new InvalidMetadata('A static subnet has no address.');
					}
					$record['addresses'][] = str_contains($address, '/') ? $address : $address . '/' . self::prefix($subnet['netmask'] ?? null);
					if (($subnet['gateway'] ?? '') !== '') {
						$gateway($subnet['gateway']);
					}
					break;
				case 'manual':
					break;
				default:
					throw new InvalidMetadata('The network configuration holds an unsupported subnet type.');
			}
			foreach (is_array($subnet['routes'] ?? null) ? $subnet['routes'] : [] as $route) {
				if (is_array($route) && self::isDefault($route)) {
					$gateway($route['gateway'] ?? null);
				}
			}
		}
		return $record;
	}

	/** A version 1 route: `destination` as a CIDR, or `network` with its `netmask`. */
	private static function isDefault(array $route): bool {
		$to = $route['destination'] ?? $route['network'] ?? null;
		return in_array($to, self::DEFAULT_ROUTES, true)
			|| (in_array($to, ['0.0.0.0', '::'], true) && in_array($route['netmask'] ?? $route['prefix'] ?? 0, [0, '0', '0.0.0.0', '::'], true));
	}

	/** @return list<mixed> a value or a list of values; the interface check validates each */
	private static function listOf(mixed $value): array {
		return is_array($value) ? array_values($value) : [$value];
	}

	/** @return list<array<string,mixed>> */
	private static function ethernets(mixed $ethernets): array {
		if (!is_array($ethernets)) {
			throw new InvalidMetadata('The network ethernets are not an object.');
		}
		$records = [];
		foreach ($ethernets as $name => $item) {
			if (!is_array($item)) {
				throw new InvalidMetadata('An ethernet definition is not an object.');
			}
			$default = false;
			foreach (is_array($item['routes'] ?? null) ? $item['routes'] : [] as $route) {
				if (!is_array($route) || !in_array($route['to'] ?? null, self::DEFAULT_ROUTES, true)) {
					continue;
				}
				$default = true;
				if (($route['via'] ?? '') !== '') {
					$via = is_string($route['via']) ? IpLiteral::parse($route['via']) : null;
					if ($via === null) {
						throw new InvalidMetadata('A default route gateway is invalid.');
					}
					$item[$via->version() === 4 ? 'gateway4' : 'gateway6'] = $route['via'];
				}
			}
			$records[] = ['name' => $item['set-name'] ?? (string)$name, 'mac' => $item['match']['macaddress'] ?? null,
				'default_route' => $default || isset($item['gateway4']) || isset($item['gateway6'])] + $item;
		}
		return $records;
	}
}
