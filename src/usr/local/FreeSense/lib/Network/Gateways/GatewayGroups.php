<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Gateways;

use FreeSense\Network\IpLiteral;
use FreeSense\Network\Routing\RoutingLinks;
use FreeSense\Network\Routing\StaticRouting;
use FreeSense\Network\VirtualIp\VirtualIp;
use FreeSense\Network\VirtualIp\VirtualIps;
use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Config\XmlFields;
use FreeSense\Firewall\Aliases\AliasGraph;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/** Saved gateway groups. Editing a group has no effect on the route or filter tables. */
final class GatewayGroups {
	public const int MAX = 64;

	private static function section(DOMDocument $doc): ?DOMElement {
		$nodes = (new DOMXPath($doc))->query('/freesense/*[local-name()="gateway_groups"]');
		if ($nodes->length > 1) throw new InvalidArgumentException('Duplicate gateway group catalog.');
		return $nodes->item(0);
	}

	/** @return array<string,GatewayGroup> keyed by stable group ID, in configuration order */
	public static function entries(DOMDocument $doc): array {
		$groups = $names = [];
		$section = self::section($doc);
		foreach ($section === null ? [] : XmlFields::elements($section) as $node) {
			if ($node->tagName !== 'group' || count($groups) >= self::MAX) throw new InvalidArgumentException('Unexpected gateway group entry.');
			$row = ['members'=>[]];
			foreach (XmlFields::elements($node) as $field) {
				$key = $field->tagName;
				if ($key === 'member') {
					if (count($row['members']) >= GatewayGroup::MAX_MEMBERS) throw new InvalidArgumentException('Gateway group exceeds the member limit.');
					$member = [];
					foreach (XmlFields::elements($field) as $item) {
						if (isset($member[$item->tagName])) throw new InvalidArgumentException('Repeated gateway member field.');
						$value = XmlFields::text($item);
						if ($item->tagName === 'tier') {
							if (preg_match('/\A[1-5]\z/',$value) !== 1) throw new InvalidArgumentException('Invalid gateway tier.');
							$value = (int)$value;
						}
						$member[$item->tagName] = $value;
					}
					$row['members'][] = $member;
				} else {
					if (isset($row[$key])) throw new InvalidArgumentException('Repeated gateway group field.');
					$row[$key] = XmlFields::text($field);
				}
			}
			$group = GatewayGroup::fromFields($row);
			$name = strtolower($group->name);
			if (isset($groups[$group->id]) || isset($names[$name])) throw new InvalidArgumentException('Duplicate gateway group identifier or name.');
			$groups[$group->id] = $group;
			$names[$name] = true;
		}
		return $groups;
	}

	private static function context(DOMDocument $doc): array {
		try {
			$links = RoutingLinks::fromDocument($doc);
			$identity = $links->context();
		} catch (InvalidArgumentException) {
			// An incomplete old assignment may still be withdrawn. No new member can bind to it.
			$links = null;
			$identity = [];
			foreach ((new DOMXPath($doc))->query('/freesense/interfaces | /freesense/routing6') as $section) {
				$identity[] = hash('sha256',$section->C14N());
			}
		}
		$gateways = ($links?->defaults ?? []) + array_column(StaticRouting::definitions($doc)['gateways'],null,'id');
		return [$links,$gateways,VirtualIps::choices($doc),$identity];
	}

	public static function draft(DOMDocument $doc): array {
		return self::snapshot(self::entries($doc),self::context($doc));
	}

	private static function snapshot(array $entries,array $context): array {
		$groups = array_values(array_map(static fn(GatewayGroup $group): array => $group->fields(),$entries));
		[$links,$gateways,$vips,$identity] = $context;
		$revision = hash('sha256',"freesense-gateway-groups-v1\n".json_encode([$groups,$identity,$gateways,$vips],JSON_THROW_ON_ERROR));
		return ['revision'=>$revision,'groups'=>$groups,'gateways'=>$gateways,'virtual_ips'=>$vips,'links_available'=>$links !== null];
	}

	/** Immutable inputs for a prospective group decision. The monitor independently checks confirmed ownership. */
	public static function review(DOMDocument $doc, GatewayGroup $group): array {
		return self::bindings($doc,$group,self::context($doc));
	}

	/** Resolve every selected member against one immutable view of the routing and virtual IP draft. */
	public static function reviewedCatalog(DOMDocument $doc): array {
		$context = self::context($doc);
		$entries = self::entries($doc);
		$reviewed = [];
		foreach ($entries as $id=>$group) $reviewed[$id] = self::bindings($doc,$group,$context);
		return [self::snapshot($entries,$context)['revision'],$entries,$reviewed];
	}

	private static function bindings(DOMDocument $doc, GatewayGroup $group, array $context): array {
		[$links,$gateways,$vips] = $context;
		if ($links === null) throw new InvalidField('members','Restore the static interface assignments before selecting gateways.');
		$result = [];
		$family = null;
		foreach ($group->members as $member) {
			$id = $member['gateway'];
			$row = $gateways[$id] ?? null;
			if (!($row['enabled'] ?? false)) throw new InvalidField('members','Select an enabled, configured gateway.');
			$link = $links->gateway($row);
			$version = IpLiteral::parse($link['gateway'])->version();
			if ($family !== null && $family !== $version) throw new InvalidField('members','Choose gateways of the same address family.');
			$family = $version;
			$localAddress = $link['primary'];
			if (isset($member['vip'])) {
				$vip = $vips[$member['vip']] ?? null;
				if (!$vip || $vip['role'] !== $link['role'] || IpLiteral::parse($vip['address'])->version() !== $family) {
					throw new InvalidField('members','Select a virtual IP on the gateway interface with the same address family.');
				}
				$localAddress = VirtualIp::fromFields($vip)->bind($doc)['address'];
			}
			$result[$id] = ['binding'=>GatewayMonitor::identity($link), 'monitor_disabled'=>$row['monitor_disabled'] ?? false,
				'link'=>$link, 'local_address'=>$localAddress] + (isset($row['weight']) ? ['weight'=>$row['weight']] : []);
		}
		return $result;
	}

	/** Compare the prospective gateway against references without requiring unrelated retired links to resolve. */
	public static function requireGatewayChange(DOMDocument $doc, string $id, ?array $old, ?array $next): void {
		foreach (self::entries($doc) as $group) {
			if ($next !== null && strcasecmp($next['name'],$group->name) === 0) throw new InvalidField('name','A gateway group already uses this name.');
			foreach ($group->members as $member) {
				if ($member['gateway'] !== $id) continue;
				if (!($next['enabled'] ?? false) || $old === null ||
					IpLiteral::parse($old['address'])->version() !== IpLiteral::parse($next['address'])->version()
					|| (isset($member['vip']) && $old['role'] !== $next['role'])) {
					throw new InvalidField('gateway','Remove or change this gateway group member first.');
				}
			}
		}
	}

	public static function requireVirtualIps(DOMDocument $doc, array $next): void {
		$choices = array_column($next,null,'id');
		foreach (self::entries($doc) as $group) {
			foreach ($group->members as $member) {
				if (!isset($member['vip'])) continue;
				$old ??= VirtualIps::choices($doc);
				$id = $member['vip'];
				$before = $old[$id] ?? null;
				$after = $choices[$id] ?? null;
				if (!$before || !$after || $before['role'] !== $after['role'] || IpLiteral::parse($before['address'])->version() !== IpLiteral::parse($after['address'])->version()) {
					throw new InvalidField('addresses','Change the gateway group endpoint before removing or moving its virtual IP.');
				}
			}
		}
	}

	public static function save(DOMDocument $doc, string $revision, ?string $id, array $fields): array {
		$entries = self::entries($doc);
		$context = self::context($doc);
		$draft = self::snapshot($entries,$context);
		if (!hash_equals($draft['revision'],$revision)) throw new DomainException('Gateway groups or their dependencies changed. Review the current configuration.');
		$rows = array_column($draft['groups'],null,'id');
		$original = $id === null ? null : ($rows[$id] ?? throw new InvalidField('id','The gateway group no longer exists.'));
		if (array_key_exists('id',$fields)) throw new InvalidField('id','The identifier is assigned by the gateway group editor.');
		if ($original === null && count($rows) >= self::MAX) throw new InvalidField('members','The gateway group limit has been reached.');
		$id ??= bin2hex(random_bytes(16));
		$group = GatewayGroup::fromFields(['id'=>$id] + $fields);
		if ($original !== null && $group->name !== $original['name']) throw new InvalidField('name','The name of a saved gateway group cannot change.');
		if ($original === null) AliasGraph::requireName($group->name);
		foreach ($draft['gateways'] as $gateway) {
			if (strcasecmp($group->name,$gateway['name']) === 0) throw new InvalidField('name','A gateway already uses this name.');
		}
		foreach ($rows as $key=>$row) {
			if ($key !== $id && strcasecmp($group->name,$row['name']) === 0) throw new InvalidField('name','A gateway group already uses this name.');
		}
		$bound = self::bindings($doc,$group,$context);
		$selected = array_search($group->name, DefaultGatewaySelection::read($doc), true);
		if ($selected !== false && $bound !== [] && IpLiteral::parse(reset($bound)['link']['gateway'])->version() !== array_search($selected, DefaultGatewaySelection::KEYS, true)) {
			throw new InvalidField('members','This gateway group is the selected default gateway. Keep members of its address family.');
		}
		if ($original !== $group->fields()) {
			$entries[$id] = $group;
			self::write($doc,$entries);
		}
		return ['revision'=>self::snapshot($entries,$context)['revision'],'id'=>$id];
	}

	public static function remove(DOMDocument $doc, string $revision, string $id): array {
		$entries = self::entries($doc);
		$context = self::context($doc);
		$draft = self::snapshot($entries,$context);
		if (!hash_equals($draft['revision'],$revision)) throw new DomainException('Gateway groups or their dependencies changed. Review the current configuration.');
		if (!isset($entries[$id])) throw new InvalidField('id','The gateway group no longer exists.');
		DefaultGatewaySelection::requireGroupUnused($doc,$entries[$id]->name,'id');
		unset($entries[$id]);
		self::write($doc,$entries);
		return ['revision'=>self::snapshot($entries,$context)['revision'],'id'=>$id];
	}

	private static function write(DOMDocument $doc, array $entries): void {
		$replacement = $doc->createElement('gateway_groups');
		foreach ($entries as $group) {
			$node = $replacement->appendChild($doc->createElement('group'));
			foreach ($group->fields() as $key=>$value) {
				if ($key !== 'members') {
					$node->appendChild($doc->createElement($key))->appendChild($doc->createTextNode($value));
					continue;
				}
				foreach ($value as $member) {
					$entry = $node->appendChild($doc->createElement('member'));
					foreach ($member as $name=>$scalar) {
						$entry->appendChild($doc->createElement($name))->appendChild($doc->createTextNode((string)$scalar));
					}
				}
			}
		}
		$old = self::section($doc);
		if ($old === null) $doc->documentElement->appendChild($replacement);
		else $old->parentNode->replaceChild($replacement,$old);
	}
}
