<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Network\Interfaces;

/* The logical interface may receive its link-layer information from a parent port. */
final readonly class InterfaceAssignment {
	public function __construct(
		public string $name,
		public string $description,
		public string $device,
		public string $port,
		public bool $enabled,
		public string $ipv4Mode,
		public string $ipv6Mode,
	) {}

	public static function fromConfig(string $name, array $fields, string $device): self {
		return new self(
			$name, (string)($fields['descr'] ?? strtoupper($name)), $device,
			(string)($fields['if'] ?? $device), isset($fields['enable']),
			self::mode((string)($fields['ipaddr'] ?? ''), ['dhcp', 'ppp', 'pppoe', 'pptp', 'l2tp']),
			self::mode((string)($fields['ipaddrv6'] ?? ''), ['dhcp6', 'slaac', 'track6', '6rd', '6to4']),
		);
	}

	private static function mode(string $value, array $dynamic): string {
		if ($value === '' || $value === 'none') {
			return 'none';
		}
		return in_array($value, $dynamic, true) ? $value : 'static';
	}

	public function status(InterfaceSnapshot $snapshot, array $stats, array $hardware, array $vendors, array $gateway): array {
		$device = $snapshot->devices[$this->device] ?? [];
		$linkDevice = !isset($device['mac']) && isset($snapshot->devices[$this->port]) ? $this->port : $this->device;
		$link = $snapshot->devices[$linkDevice] ?? [];
		$mac = $link['mac'] ?? '';
		$media = $link['media'] ?? '';
		$oui = preg_match('/^(?:[[:xdigit:]]{2}:){5}[[:xdigit:]]{2}$/D', $mac)
			? strtoupper(substr(str_replace(':', '', $mac), 0, 6)) : '';
		$lagg = $device['lagg'] ?? null;
		if ($lagg !== null) {
			$lagg = ['proto' => $lagg['proto'] ?? '', 'hash' => $lagg['hash'] ?? '',
				'ports' => array_map(static fn(array $member): array => [
					'name' => $member['name'], 'active' => in_array('ACTIVE', $member['flags'], true),
					'flags' => $member['flags'],
				], $lagg['ports'] ?? [])];
		}
		$counters = [];
		foreach (['in_bytes' => 'inbytes', 'out_bytes' => 'outbytes', 'in_packets' => 'inpkts',
			'out_packets' => 'outpkts', 'in_errors' => 'inerrs', 'out_errors' => 'outerrs',
			'in_drops' => 'iqdrops', 'out_drops' => 'oqdrops', 'collisions' => 'collisions'] as $key => $source) {
			$counters[$key] = isset($stats[$source]) ? (int)$stats[$source] : null;
		}

		return [
			'name' => $this->name, 'description' => $this->description, 'device' => $this->device,
			'port' => $this->port, 'kind' => $this->kind($device), 'enabled' => $this->enabled,
			'link' => ['state' => self::state($device), 'status' => $link['status'] ?? '', 'media' => $media]
				+ LinkMedia::decode($media, isset($stats['baudrate']) ? (int)$stats['baudrate'] : null)->fields,
			'mac' => $mac, 'vendor' => $vendors[$oui] ?? '', 'mtu' => $device['mtu'] ?? null,
			'ipv4' => $device['inet'] ?? [], 'ipv6' => array_values(array_filter($device['inet6'] ?? [],
				static fn(array $address): bool => !in_array('detached', $address['flags'], true))),
			'addressing' => ['ipv4' => $this->ipv4Mode, 'ipv6' => $this->ipv6Mode],
			'gateway' => ['ipv4' => (string)($gateway['ipv4'] ?? ''), 'ipv6' => (string)($gateway['ipv6'] ?? '')],
			'vlan' => $device['vlan'] ?? null, 'lagg' => $lagg, 'groups' => $device['groups'] ?? [],
			'hardware' => $hardware[$linkDevice] ?? null, 'counters' => $counters,
		];
	}

	private static function state(array $device): string {
		if ($device === []) {
			return 'down';
		}
		if (!in_array('UP', $device['flags'], true)) {
			return 'admin_down';
		}
		$status = strtolower($device['status'] ?? '');
		$up = $status === '' ? in_array('RUNNING', $device['flags'], true)
			: in_array($status, ['active', 'associated', 'running'], true);
		return $up ? 'up' : 'down';
	}

	private function kind(array $device): string {
		return match (true) {
			isset($device['vlan']) => 'vlan', isset($device['lagg']) => 'lagg',
			isset($device['ssid']), str_starts_with($device['media'] ?? '', 'IEEE 802.11') => 'wireless',
			(bool)preg_match('/^bridge\d+$/D', $this->device) => 'bridge',
			(bool)preg_match('/^(?:pppoe|pptp|l2tp|ppp)\d+$/D', $this->device) => 'ppp',
			(bool)preg_match('/^(?:ovpn[cs]|tun_wg|wg|gif|gre|ipsec|tun|tap|vxlan)\d+$/D', $this->device) => 'tunnel',
			(bool)preg_match('/^lo\d+$/D', $this->device) => 'loopback',
			isset($device['mac']) => 'ethernet', default => 'other',
		};
	}
}
