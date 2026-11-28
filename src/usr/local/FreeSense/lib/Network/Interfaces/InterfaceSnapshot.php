<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Network\Interfaces;

/** A point-in-time view of the kernel interface facts. Device order follows the kernel list. */
final readonly class InterfaceSnapshot {
	private function __construct(public array $devices, public array $nd6Options) {}

	/**
	 * @param list<array<string,mixed>> $rows `interfaces()` rows of the native helper; optional fields (vlan, lagg, ssid,
	 *        channel, sfp, nd6_options, address flags) may be absent and then leave the device key out.
	 */
	public static function fromRows(array $rows): self {
		$devices = [];
		$nd6 = [];
		foreach ($rows as $row) {
			if (!is_array($row) || !is_string($row['name'] ?? null) || $row['name'] === '') {
				continue;
			}
			$name = $row['name'];
			$devices[$name] = self::device($row);
			if (isset($row['nd6_options']) && is_array($row['nd6_options'])) {
				$nd6[$name] = self::names($row['nd6_options']);
			}
		}
		return new self($devices, $nd6);
	}

	/** @return list<string> */
	private static function names(mixed $list): array {
		return is_array($list) ? array_values(array_filter($list, is_string(...))) : [];
	}

	private static function device(array $row): array {
		$data = ['flags' => self::names($row['flags'] ?? []), 'mtu' => is_int($row['mtu'] ?? null) ? $row['mtu'] : 0,
			'inet' => [], 'inet6' => []];
		foreach ((array)($row['addresses'] ?? []) as $fact) {
			$family = is_array($fact) ? ($fact['family'] ?? null) : null;
			if ($family === 'inet' || $family === 'inet6') {
				$address = self::address($family, $fact);
				if ($address !== null) {
					$data[$family][] = $address;
				}
			}
		}
		if (is_string($row['mac'] ?? null) && preg_match('/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/iD', $row['mac'])) {
			$data['mac'] = strtolower($row['mac']);
		}
		$groups = self::names($row['groups'] ?? []);
		if ($groups !== []) {
			$data['groups'] = $groups;
		}
		$media = is_array($row['media'] ?? null) ? $row['media'] : null;
		if ($media !== null) {
			$text = self::mediaText($media);
			if ($text !== '') {
				$data['media'] = $text;
			}
			if (is_string($media['status'] ?? null) && $media['status'] !== '') {
				$data['status'] = $media['status'];
			}
		}
		$vlan = $row['vlan'] ?? null;
		if (is_array($vlan) && isset($vlan['tag'], $vlan['parent'])) {
			$data['vlan'] = ['tag' => (int)$vlan['tag'], 'proto' => $vlan['proto'] ?? '',
				'pcp' => isset($vlan['pcp']) ? (int)$vlan['pcp'] : null, 'parent' => (string)$vlan['parent']];
		}
		$lagg = $row['lagg'] ?? null;
		if (is_array($lagg) && isset($lagg['proto'])) {
			$ports = [];
			foreach ((array)($lagg['ports'] ?? []) as $port) {
				if (is_array($port) && is_string($port['name'] ?? null)) {
					$ports[] = ['name' => $port['name'], 'flags' => self::names($port['flags'] ?? [])];
				}
			}
			$data['lagg'] = ['proto' => (string)$lagg['proto'], 'hash' => (string)($lagg['hash'] ?? ''), 'ports' => $ports];
		}
		if (is_string($row['ssid'] ?? null)) {
			$data['ssid'] = $row['ssid'];
			if (is_int($row['channel'] ?? null)) {
				$data['channel'] = $row['channel'];
			}
		}
		if (is_array($row['sfp'] ?? null) && $row['sfp'] !== []) {
			$data['sfp'] = $row['sfp'];
		}
		return $data;
	}

	/** The active medium as ifconfig prints it: "Ethernet autoselect (1000baseT <full-duplex>)". */
	private static function mediaText(array $media): string {
		$type = is_string($media['type'] ?? null) ? trim($media['type']) : '';
		$subtype = is_string($media['subtype'] ?? null) ? trim($media['subtype']) : '';
		$options = self::names($media['options'] ?? []);
		$list = $options === [] ? '' : '<' . implode(',', $options) . '>';
		if ($type === '' && $subtype === '') {
			return '';
		}
		if ($subtype === '' || str_starts_with($subtype, 'autoselect')) {
			return trim($type . ' ' . $subtype . ($list === '' ? '' : ' ' . $list));
		}
		return trim($type . ' autoselect (' . $subtype . ($list === '' ? '' : ' ' . $list) . ')');
	}

	private static function address(string $family, array $fact): ?array {
		$host = is_string($fact['address'] ?? null) ? strtolower(explode('%', $fact['address'], 2)[0]) : '';
		$ipv6 = $family === 'inet6';
		if (filter_var($host, FILTER_VALIDATE_IP, $ipv6 ? FILTER_FLAG_IPV6 : FILTER_FLAG_IPV4) === false) {
			return null;
		}
		$address = ['address' => $host, 'prefix' => is_int($fact['prefix'] ?? null) ? $fact['prefix'] : null];
		if ($ipv6) {
			$address['scope'] = match (true) {
				$host === '::1' => 'loopback',
				str_starts_with($host, 'fe80:') => 'link',
				(bool)preg_match('/^f[cd][[:xdigit:]]{2}:/', $host) => 'ula',
				default => 'global',
			};
			$address['flags'] = array_values(array_intersect(
				['deprecated', 'tentative', 'detached', 'duplicated', 'autoconf', 'temporary'],
				self::names($fact['flags'] ?? []),
			));
		}
		return $address;
	}
}
