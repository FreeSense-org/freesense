<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\Ipsec;

use DOMDocument;
use DOMXPath;
use FreeSense\Network\Gateways\GatewayGroups;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Routing\RoutingLinks;
use FreeSense\Network\Routing\StaticRouting;
use FreeSense\Network\VirtualIp\VirtualIps;
use Throwable;

/**
 * The phase 1 "Interface" choices of 1.2 (ipsec_p1_interface_list()): assigned interfaces, virtual IPs (stored as `_vip<id>`)
 * and gateway groups (stored by name), and what each resolves to: the interface role whose device carries the traffic, for a
 * virtual IP its address, and the next hop towards a remote peer (ipsec_setup_routes()). A gateway group resolves to its live
 * member (get_failover_interface()): the gateway monitor's current selection passed in `$live` (IpsecFailover), else its
 * lowest-tier member.
 */
final readonly class IpsecEndpoints {
	public const string VIP_PREFIX = '_vip';

	/** @var array<string,string> role => label */
	public array $roles;
	/** @var array<string,string> role => device */
	public array $devices;
	/** @var array<string,array{role:string,address:string,description:string}> id => VIP */
	public array $vips;
	/** @var array<string,list<array{gateway:string,tier:int,vip?:string}>> group name => members, lowest tier first */
	public array $groups;
	/** @var array<string,array{role:string,address:string}> gateway id => interface role and next hop */
	public array $gateways;

	/** @param array<string,array{gateway:string,next_hop?:string,local_address?:string}> $live group name => the monitor's current member */
	public function __construct(DOMDocument $document, private array $live = []) {
		$xpath = new DOMXPath($document);
		$roles = $devices = [];
		try {
			foreach (InterfaceBinding::diagnosticAssignments($document) as $role => $device) {
				$descr = trim($xpath->evaluate('string(/*/interfaces/' . $role . '/descr)'));
				$roles[$role] = $descr !== '' ? $descr : strtoupper($role);
				$devices[$role] = $device;
			}
		} catch (Throwable) {
		}
		$vips = [];
		try {
			foreach (VirtualIps::entries($document) as $vip) {
				$vips[$vip['id']] = ['role' => $vip['role'], 'address' => $vip['address'], 'description' => $vip['description'] ?? ''];
			}
		} catch (Throwable) {
		}
		$groups = [];
		try {
			foreach (GatewayGroups::entries($document) as $group) {
				$row = is_array($group) ? $group : $group->fields();
				$members = $row['members'] ?? [];
				usort($members, static fn(array $a, array $b): int => $a['tier'] <=> $b['tier']);
				$groups[(string)$row['name']] = $members;
			}
		} catch (Throwable) {
		}
		$gateways = [];
		try {
			foreach (RoutingLinks::fromDocument($document)->defaults as $id => $gateway) {
				$gateways[(string)$id] = ['role' => (string)($gateway['role'] ?? ''), 'address' => (string)($gateway['address'] ?? '')];
			}
		} catch (Throwable) {
		}
		try {
			foreach (StaticRouting::definitions($document)['gateways'] as $gateway) {
				if (($gateway['enabled'] ?? true) !== false) {
					$gateways[(string)$gateway['id']] = ['role' => (string)$gateway['role'], 'address' => (string)$gateway['address']];
				}
			}
		} catch (Throwable) {
		}
		$this->roles = $roles;
		$this->devices = $devices;
		$this->vips = $vips;
		$this->groups = $groups;
		$this->gateways = $gateways;
	}

	/** @return array<string,string> stored value => label, in the 1.2 order (interfaces, virtual IPs, gateway groups) */
	public function choices(): array {
		$list = $this->roles;
		foreach ($this->vips as $id => $vip) {
			$list[self::VIP_PREFIX . $id] = $vip['address'] . ($vip['description'] !== '' ? ' (' . $vip['description'] . ')' : '');
		}
		foreach (array_keys($this->groups) as $name) {
			$list[$name] = 'GW Group ' . $name;
		}
		return $list;
	}

	public function isGroup(string $interface): bool {
		return isset($this->groups[$interface]) && !isset($this->roles[$interface]);
	}

	/**
	 * @return array{role:string,address:string,gateway:string}|null role, fixed local address ('' = the role's own address) and the
	 * member gateway id ('' for an interface or virtual IP) of a stored value
	 */
	public function resolve(string $interface): ?array {
		if (isset($this->roles[$interface])) {
			return ['role' => $interface, 'address' => '', 'gateway' => ''];
		}
		if (str_starts_with($interface, self::VIP_PREFIX)) {
			$vip = $this->vips[substr($interface, strlen(self::VIP_PREFIX))] ?? null;
			return $vip === null ? null : ['role' => $vip['role'], 'address' => $vip['address'], 'gateway' => ''];
		}
		$members = $this->groups[$interface] ?? [];
		$liveId = $this->live[$interface]['gateway'] ?? null;
		if ($liveId !== null) {
			// The monitor's member first, then the configured order (a stale selection never blocks the tunnel).
			usort($members, static fn(array $a, array $b): int => ($b['gateway'] === $liveId) <=> ($a['gateway'] === $liveId));
		}
		foreach ($members as $member) {
			if (isset($member['vip'], $this->vips[$member['vip']])) {
				return ['role' => $this->vips[$member['vip']]['role'], 'address' => $this->vips[$member['vip']]['address'], 'gateway' => $member['gateway']];
			}
			$role = $this->gateways[$member['gateway']]['role'] ?? '';
			if ($role !== '') {
				return ['role' => $role, 'address' => '', 'gateway' => $member['gateway']];
			}
		}
		return null;
	}

	/** Every interface role a stored value can use (all members of a gateway group), for firewall permits. @return list<string> */
	public function roles(string $interface): array {
		if (!$this->isGroup($interface)) {
			$one = $this->resolve($interface);
			return $one === null ? [] : [$one['role']];
		}
		$roles = [];
		foreach ($this->groups[$interface] as $member) {
			$role = isset($member['vip'], $this->vips[$member['vip']]) ? $this->vips[$member['vip']]['role'] : ($this->gateways[$member['gateway']]['role'] ?? '');
			if ($role !== '' && !in_array($role, $roles, true)) {
				$roles[] = $role;
			}
		}
		return $roles;
	}

	/**
	 * The next hop towards a peer of the family through a stored endpoint (interface_has_gateway()/get_interface_gateway() of
	 * ipsec_setup_routes()): the live or chosen member gateway for a group, else the interface's gateway; '' when there is none.
	 */
	public function nextHop(string $interface, string $family): string {
		$endpoint = $this->resolve($interface);
		if ($endpoint === null) {
			return '';
		}
		$v6 = $family === 'inet6';
		if ($endpoint['gateway'] !== '') {
			$hop = $this->live[$interface]['next_hop'] ?? ($this->gateways[$endpoint['gateway']]['address'] ?? '');
			if ($hop !== '' && str_contains($hop, ':') === $v6) {
				return $hop;
			}
		}
		foreach ($this->gateways as $gateway) {
			if ($gateway['role'] === $endpoint['role'] && $gateway['address'] !== '' && filter_var($gateway['address'], FILTER_VALIDATE_IP) !== false
				&& str_contains($gateway['address'], ':') === $v6) {
				return $gateway['address'];
			}
		}
		return '';
	}
}
