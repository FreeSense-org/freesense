<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Routing;

use FreeSense\Network\Gateways\DynamicGateway;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\LanAddress;
use FreeSense\Network\Interfaces\StaticIpv6;
use FreeSense\Network\IpLiteral;
use FreeSense\Config\PrivateFile;
use FreeSense\System\KernelBoot;
use FreeSense\Validation\TextFormat;
use RuntimeException;

final readonly class StaticRouteReceipt {
	private const int LIMIT = 2097152;
	public const array EMPTY = ['definitions'=>['gateways'=>[],'routes'=>[]], 'routes'=>[], 'gateways'=>[]];
	private string $file;

	public function __construct(string $directory) {
		$this->file = $directory . '/static-route-ownership.json';
	}

	private static function binding(mixed $route): void {
		if (!is_array($route) || !is_string($route['destination'] ?? null) || StaticRoute::destination($route['destination']) !== $route['destination']
			|| !is_string($route['gateway'] ?? null) || str_contains($route['destination'], ':') !== str_contains($route['gateway'], ':')
			|| (DynamicGateway::isDynamic($route) && !DynamicGateway::resolved($route))) {
			throw new RuntimeException('Invalid saved native route destination.');
		}
		self::requireLink(array_diff_key($route,['destination'=>true]));
	}

	public static function requireLink(array $route): void {
		if (($route['dynamic'] ?? null) === true) {
			// A lease or link owns the addresses of a dynamic binding; only its interface and shape are checked here.
			if (array_keys($route) !== ['gateway','role','device','primary','prefix','dynamic'] || !is_string($route['gateway']) || !is_string($route['primary'])
				|| IpLiteral::parse($route['gateway']) === null || IpLiteral::parse($route['primary']) === null || !is_int($route['prefix'])
				|| str_contains($route['gateway'], ':') !== str_contains($route['primary'], ':') || !is_string($route['role'])
				|| !InterfaceBinding::validRole($route['role']) || !is_string($route['device']) || !InterfaceBinding::validDevice($route['device'])) {
				throw new RuntimeException('Invalid saved native route binding.');
			}
			return;
		}
		// A non-local gateway (1.2 nonlocalgateway) carries one more key: it is not on the subnet of its interface.
		$nonlocal = ($route['nonlocal'] ?? null) === true;
		if (array_keys($route) !== ['gateway','role','device','primary','prefix',...($nonlocal ? ['nonlocal'] : [])] || !is_string($route['gateway']) || !RouteGateway::validAddress($route['gateway'])
			|| !is_string($route['primary']) || !TextFormat::RoutedHost->accepts($route['primary'])
			|| !is_string($route['role']) || !InterfaceBinding::validRole($route['role'])
			|| !is_string($route['device']) || !InterfaceBinding::validDevice($route['device']) || !is_int($route['prefix'])) {
			throw new RuntimeException('Invalid saved native route binding.');
		}
		$address = $route['gateway'];
		$primary = $route['primary'];
		$v6 = str_contains($address, ':');
		if (str_contains($primary, ':') !== $v6
			|| inet_ntop(inet_pton($address)) !== $address || inet_ntop(inet_pton($primary)) !== $primary || $address === $primary) {
			throw new RuntimeException('The route and gateway binding use incompatible addresses.');
		}
		if ($v6) {
			if ($route['prefix'] !== 64 || (!$nonlocal && !str_starts_with($address,'fe80:') && StaticIpv6::network($primary) !== StaticIpv6::network($address))) {
				throw new RuntimeException('The saved IPv6 gateway is outside its bound interface.');
			}
		} elseif ($route['prefix'] < 1 || $route['prefix'] > 32 || (!$nonlocal && !LanAddress::isHostOnNetwork($address, LanAddress::network($primary . '/' . $route['prefix'])))) {
			throw new RuntimeException('The saved IPv4 gateway is outside its bound interface.');
		}
	}

	/** Validate one consistent map of confirmed physical next hops, across named and System gateways. */
	public static function gatewayLinks(array $gateways): array {
		$hops = $devices = $roles = $networks = [];
		foreach ($gateways as $id=>$entry) {
			if (!is_string($id) || !StaticRoute::validGateway($id) || !is_array($entry) || array_keys($entry) !== ['link','monitor_disabled']
				|| !is_bool($entry['monitor_disabled']) || !is_array($entry['link'])) throw new RuntimeException('Invalid approved gateway member.');
			$link = $entry['link'];
			StaticRouteReceipt::requireLink($link);
			$role = $link['role'];
			$device = $link['device'];
			$family = IpLiteral::parse($link['gateway'])->version();
			$network = [$link['primary'],$link['prefix']];
			if (isset($hops[$device][$link['gateway']]) || ($devices[$role] ?? $device) !== $device || ($roles[$device] ?? $role) !== $role
				|| ($networks[$role][$family] ?? $network) !== $network) throw new RuntimeException('Conflicting gateway interface bindings.');
			$hops[$device][$link['gateway']] = true;
			$devices[$role] = $device;
			$roles[$device] = $role;
			$networks[$role][$family] = $network;
			if (DynamicGateway::builtinId($id) && ($id !== $role.$family
				|| (!DynamicGateway::isDynamic($link) && $role !== 'wan'))) {
				throw new RuntimeException('Invalid System WAN group binding.');
			}
		}
		return $hops;
	}

	private static function generation(mixed $value): void {
		if (!is_array($value) || array_keys($value) !== ['definitions','routes','gateways'] || !is_array($value['definitions'])
			|| StaticRouting::normalize($value['definitions']) !== $value['definitions'] || !is_array($value['routes'])) {
			throw new RuntimeException('Invalid static routing generation.');
		}
		$names = array_column(array_filter($value['definitions']['gateways'],static fn(array $row): bool => $row['enabled']),null,'id');
		if (!is_array($value['gateways']) || array_diff_key($names,$value['gateways']) || array_diff_key($value['gateways'],$names)) {
			throw new RuntimeException('Named gateway ownership differs from its approved catalog.');
		}
		foreach ($value['gateways'] as $id=>$link) {
			if (!is_array($link) || ($link['gateway'] ?? null) !== $names[$id]['address'] || ($link['role'] ?? null) !== $names[$id]['role']) {
				throw new RuntimeException('Named gateway binding changed.');
			}
			self::requireLink($link);
		}
		$selected = array_column(array_filter($value['definitions']['routes'], static fn(array $row): bool => $row['enabled']), null,'id');
		// Older receipts could retain disabled references to a draft gateway. They own no native route.
		StaticRouting::requireReferences(['gateways'=>$value['definitions']['gateways'], 'routes'=>$selected]);
		// A route through a dynamic gateway without a next hop owns no native route yet.
		$selected = array_filter($selected, static fn(array $row): bool => isset($value['routes'][$row['id']]) || !DynamicGateway::builtinId($row['gateway']));
		ksort($selected,SORT_STRING);
		if (array_keys($selected) !== array_keys($value['routes'])) throw new RuntimeException('The saved route generation is incomplete.');
		foreach ($value['routes'] as $id=>$row) {
			self::binding($row);
			$ref = $selected[$id]['gateway'];
			$named = $value['gateways'][$ref] ?? null;
			if ($selected[$id]['destination'] !== $row['destination']
				|| ($named === null ? !DynamicGateway::builtinId($ref) || $row['role'] !== DynamicGateway::parts($ref)['role']
					: array_diff_key($row, ['destination'=>true]) !== $named)) {
				throw new RuntimeException('Route generation differs from its confirmed destination or gateway binding.');
			}
		}
	}

	private static function owned(mixed $entry): void {
		if (!is_array($entry) || array_keys($entry) !== ['route','nhop'] || !is_int($entry['nhop']) || $entry['nhop'] < 1) {
			throw new RuntimeException('Invalid static route ownership.');
		}
		self::binding($entry['route']);
	}

	public function read(): array {
		$bytes = PrivateFile::read($this->file,self::LIMIT);
		if ($bytes === null) return ['boot'=>null,'active'=>self::EMPTY,'previous'=>null,'owned'=>[],'pending'=>null];
		$record = json_decode($bytes,true,16,JSON_THROW_ON_ERROR);
		if (!is_array($record) || array_keys($record) !== ['boot','active','previous','owned','pending']
			|| !KernelBoot::valid($record['boot']) || !is_array($record['owned']) || count($record['owned']) > 2 * StaticRouting::MAX_ROUTES) {
			throw new RuntimeException('Invalid private static routing receipt.');
		}
		self::generation($record['active']);
		if ($record['previous'] !== null) self::generation($record['previous']);
		foreach ($record['owned'] as $dest=>$entry) {
			self::owned($entry);
			if ($entry['route']['destination'] !== $dest) throw new RuntimeException('Invalid owned route destination.');
		}
		if ($record['pending'] !== null) {
			$pending = $record['pending'];
			if (!is_array($pending) || array_keys($pending) !== ['before','after'] || ($pending['before'] === null && $pending['after'] === null)) {
				throw new RuntimeException('Invalid pending static route update.');
			}
			if ($pending['before'] !== null) self::owned($pending['before']);
			if ($pending['after'] !== null) self::binding($pending['after']);
			$dest = $pending['before']['route']['destination'] ?? $pending['after']['destination'];
			if ($pending['before'] !== ($record['owned'][$dest] ?? null) || ($pending['after']['destination'] ?? $dest) !== $dest) {
				throw new RuntimeException('Pending route update has no corresponding ownership.');
			}
		}
		return $record;
	}

	public function save(array $record): void {
		$bytes = json_encode($record,JSON_THROW_ON_ERROR);
		if (strlen($bytes) > self::LIMIT) throw new RuntimeException('Static routing receipt exceeds its limit.');
		PrivateFile::replace($this->file,$bytes);
	}
}
