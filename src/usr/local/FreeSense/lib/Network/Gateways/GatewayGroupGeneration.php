<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Gateways;

use FreeSense\Network\IpLiteral;
use FreeSense\Network\Routing\RouteGateway;
use FreeSense\Network\Routing\RoutingLinks;
use FreeSense\Network\Routing\StaticRouteReceipt;
use FreeSense\Network\VirtualIp\VirtualIpReceipt;
use FreeSense\Network\VirtualIp\VirtualIps;
use DOMDocument;
use DomainException;
use RuntimeException;

/** An immutable group approval contains logical choices and exact bindings, independent of changing health. */
final readonly class GatewayGroupGeneration {
	public string $digest;

	private function __construct(public array $groups, public array $gateways, public array $virtualIps, public array $weights = []) {
		foreach ($groups as $group) {
			$tiers = [];
			foreach ($group->members as $member) $tiers[$member['tier']][] = $weights[$member['gateway']] ?? 1;
			foreach ($tiers as $tier) GatewayLoadBalancing::repetitions($tier);
		}
		$stable = array_replace($this->input(), ['gateways'=>DynamicGateway::stableBindings($gateways)]);
		$this->digest = hash('sha256',"freesense-approved-gateway-groups-v1\n".json_encode($stable,JSON_THROW_ON_ERROR));
	}

	public function input(): array {
		return ['groups'=>array_values(array_map(static fn(GatewayGroup $group): array => $group->fields(),$this->groups)),
			'gateways'=>$this->gateways,'virtual_ips'=>$this->virtualIps] + ($this->weights ? ['weights'=>$this->weights] : []);
	}

	/** The same approval with each dynamic binding as the interface client provides it now. */
	public function rebound(RoutingLinks $links): self {
		$gateways = $this->gateways;
		foreach ($gateways as $id=>$entry) {
			$row = DynamicGateway::isDynamic($entry['link']) ? ($links->defaults[$id] ?? null) : null;
			if ($row === null) continue;
			$link = $links->gateway($row);
			if (DynamicGateway::same($link,$entry['link'])) $gateways[$id]['link'] = $link;
		}
		return $gateways === $this->gateways ? $this : new self($this->groups,$gateways,$this->virtualIps,$this->weights);
	}

	public static function empty(): self {
		return new self([],[],[]);
	}

	/** A single settings snapshot supplies both the caller's draft CAS and every resolved member. */
	public static function candidate(DOMDocument $doc, string $revision): self {
		[$current,$groups,$reviewed] = GatewayGroups::reviewedCatalog($doc);
		if (!hash_equals($current,$revision)) throw new DomainException('Gateway group settings or their dependencies changed. Refresh before approval.');
		$gateways = $vips = $weights = [];
		foreach ($groups as $id=>$group) {
			foreach ($group->members as $member) {
				$gateway = $member['gateway'];
				$resolved = $reviewed[$id][$gateway];
				if (isset($resolved['weight'])) $weights[$gateway] = $resolved['weight'];
				$link = $resolved['link'];
				$gateways[$gateway] = ['link'=>$link, 'monitor_disabled'=>$resolved['monitor_disabled']];
				if (isset($member['vip'])) {
					$vips[$member['vip']] = ['role'=>$link['role'],'device'=>$link['device'],'address'=>$resolved['local_address'],
						'primary'=>$link['primary'],'prefix'=>$link['prefix']];
				}
			}
		}
		ksort($gateways,SORT_STRING);
		ksort($vips,SORT_STRING);
		ksort($weights,SORT_STRING);
		return new self($groups,$gateways,$vips,$weights);
	}

	/** Decode only the canonical, closed representation. Never reconstruct historical members from a new draft. */
	public static function fromInput(mixed $input): self {
		if (!is_array($input) || !in_array(array_keys($input),[['groups','gateways','virtual_ips'],['groups','gateways','virtual_ips','weights']],true)
			|| !is_array($input['groups']) || !array_is_list($input['groups']) || count($input['groups']) > GatewayGroups::MAX
			|| !is_array($input['gateways']) || count($input['gateways']) > GatewayGroup::MAX_MEMBERS
			|| !is_array($input['virtual_ips']) || count($input['virtual_ips']) > VirtualIps::MAX) {
			throw new RuntimeException('Invalid approved gateway group catalog.');
		}
		$gateways = $input['gateways'];
		$hops = StaticRouteReceipt::gatewayLinks($gateways);
		$vips = VirtualIpReceipt::links($input['virtual_ips']);
		foreach ($vips as $vip) {
			foreach ($hops as $addresses) {
				if (isset($addresses[$vip['address']])) throw new RuntimeException('A local gateway group endpoint is also a next hop.');
			}
		}
		$groups = $names = $usedGateways = $usedVips = [];
		foreach ($input['groups'] as $fields) {
			if (!is_array($fields)) throw new RuntimeException('Invalid saved gateway group.');
			$group = GatewayGroup::fromFields($fields);
			$name = strtolower($group->name);
			if ($group->fields() !== $fields || isset($groups[$group->id]) || isset($names[$name])) throw new RuntimeException('Duplicate or noncanonical gateway group.');
			$groups[$group->id] = $group;
			$names[$name] = true;
			$family = null;
			foreach ($group->members as $member) {
				$id = $member['gateway'];
				$link = $gateways[$id]['link'] ?? throw new RuntimeException('Missing approved gateway binding.');
				$version = IpLiteral::parse($link['gateway'])->version();
				if ($family !== null && $version !== $family) throw new RuntimeException('Incompatible gateway group address families.');
				$family = $version;
				$usedGateways[$id] = true;
				if (!isset($member['vip'])) continue;
				$vip = $vips[$member['vip']] ?? throw new RuntimeException('Missing gateway group local endpoint.');
				if (array_diff_key($vip,['address'=>true]) !== array_diff_key($link,['gateway'=>true]) || $vip['address'] === $link['gateway']) {
					throw new RuntimeException('A gateway group endpoint differs from its interface or next hop.');
				}
				$usedVips[$member['vip']] = true;
			}
		}
		ksort($usedGateways,SORT_STRING);
		ksort($usedVips,SORT_STRING);
		if (array_keys($usedGateways) !== array_keys($gateways) || array_keys($usedVips) !== array_keys($vips)) throw new RuntimeException(
			'Unreferenced or unsorted gateway group binding.');
		$weights = $input['weights'] ?? [];
		if (array_key_exists('weights',$input) && (!is_array($weights) || !$weights ||
			array_keys($weights) !== array_keys(array_intersect_key($gateways,$weights)))) throw new RuntimeException('Invalid approved gateway weights.');
		foreach ($weights as $id=>$weight) {
			if ((DynamicGateway::builtinId($id) && !DynamicGateway::isDynamic($gateways[$id]['link'])) || RouteGateway::weight($weight) === 1) {
				throw new RuntimeException('Unexpected weight for this gateway.');
			}
		}
		return new self($groups,$gateways,$vips,$weights);
	}

	/** Select only rule-referenced groups, with their original gateway and endpoint identities. */
	public function referenced(array $ids): self {
		if (!array_is_list($ids) || count($ids) > GatewayGroups::MAX) throw new DomainException('Invalid gateway group references.');
		$groups = $gateways = $vips = [];
		foreach ($ids as $id) {
			if (!is_string($id) || isset($groups[$id]) || !isset($this->groups[$id])) throw new DomainException('Review the referenced approved gateway groups.');
			$group = $groups[$id] = $this->groups[$id];
			foreach ($group->members as $member) {
				$gateways[$member['gateway']] = true;
				if (isset($member['vip'])) $vips[$member['vip']] = true;
			}
		}
		ksort($groups,SORT_STRING);
		return new self($groups,array_intersect_key($this->gateways,$gateways),array_intersect_key($this->virtualIps,$vips),array_intersect_key($this->weights,$gateways));
	}

	/** Keep the original generation's input when solely withdrawing saved groups from an unavailable topology. */
	public function withdrawal(array $rows): ?self {
		if (count($rows) >= count($this->groups)) return null;
		$groups = $gateways = $vips = [];
		foreach ($rows as $fields) {
			$group = $this->groups[$fields['id']] ?? null;
			if ($group === null || $group->fields() !== $fields) return null;
			$groups[$group->id] = $group;
			foreach ($group->members as $member) {
				$gateways[$member['gateway']] = true;
				if (isset($member['vip'])) $vips[$member['vip']] = true;
			}
		}
		if (array_keys($groups) !== array_keys(array_intersect_key($this->groups,$groups))) return null;
		return new self($groups,array_intersect_key($this->gateways,$gateways),array_intersect_key($this->virtualIps,$vips),array_intersect_key($this->weights,$gateways));
	}
}
