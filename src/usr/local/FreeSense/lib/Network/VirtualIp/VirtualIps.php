<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\VirtualIp;

use FreeSense\Network\Gateways\GatewayGroups;
use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Config\XmlFields;
use FreeSense\Dhcp\ScopeSettings;
use FreeSense\Firewall\Nat\PortForwards;
use FreeSense\Firewall\Nat\OneToOneMappings;
use FreeSense\Firewall\Nat\OneToOnePolicy;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * The virtual IP list in its 1.2 shape, `virtualip/vip` (mode, interface, vhid, advskew, advbase, password, uniqid, descr, type,
 * subnet_bits, subnet, noexpand). Rows use the names of VirtualIp; elements this release does not read are kept.
 */
final class VirtualIps {
	public const int MAX = 64;
	/** Row field => element, in the order the pinned page saved them. */
	private const array ELEMENTS = ['mode' => 'mode', 'role' => 'interface', 'noexpand' => 'noexpand', 'vhid' => 'vhid', 'advskew' => 'advskew',
		'advbase' => 'advbase', 'password' => 'password', 'id' => 'uniqid', 'description' => 'descr', 'type' => 'type',
		'subnet_bits' => 'subnet_bits', 'address' => 'subnet'];

	private static function section(DOMDocument $doc): ?DOMElement {
		$nodes = (new DOMXPath($doc))->query('/freesense/virtualip');
		if ($nodes->length > 1) throw new InvalidArgumentException('Expected one virtual IP catalog.');
		return $nodes->item(0);
	}

	/** @return array<string,DOMElement> stored entries by identifier */
	private static function elements(DOMDocument $doc): array {
		$section = self::section($doc);
		$elements = [];
		foreach ($section === null ? [] : XmlFields::elements($section) as $node) {
			if ($node->tagName !== 'vip' || count($elements) >= self::MAX) throw new InvalidArgumentException('Unexpected virtual IP entry.');
			if (XmlFields::elements($node) === []) continue;
			$id = trim($node->getElementsByTagName('uniqid')->item(0)?->textContent ?? '');
			if ($id === '') {
				// Proxy ARP and Other entries of 1.2 carry no uniqid: derive a stable one from what identifies them.
				$id = md5(implode('|', array_map(static fn(string $name): string => trim($node->getElementsByTagName($name)->item(0)?->textContent ?? ''),
					['mode', 'interface', 'subnet', 'subnet_bits'])));
			}
			if (isset($elements[$id])) throw new InvalidArgumentException('Repeated virtual IP identifier.');
			$elements[$id] = $node;
		}
		return $elements;
	}

	/** Every saved virtual IP as a row, including CARP passwords: for owners that apply them, never for display. */
	public static function entries(DOMDocument $doc): array {
		$rows = [];
		foreach (self::elements($doc) as $id => $node) {
			$values = [];
			foreach (XmlFields::elements($node) as $field) {
				if (array_key_exists($field->tagName, $values)) throw new InvalidArgumentException('Repeated virtual IP field.');
				$values[$field->tagName] = XmlFields::text($field);
			}
			$mode = $values['mode'] ?? 'ipalias';
			$row = ['id' => (string)$id, 'role' => ($values['interface'] ?? '') === '' ? 'wan' : $values['interface'], 'address' => $values['subnet'] ?? '',
				'mode' => $mode];
			if ($mode === 'carp') {
				$row += ['vhid' => $values['vhid'] ?? '', 'advbase' => $values['advbase'] ?? '', 'advskew' => $values['advskew'] ?? '',
					'password' => $values['password'] ?? ''];
			}
			if ($mode === 'proxyarp' || $mode === 'other') {
				$row['type'] = ($values['type'] ?? '') === 'network' ? 'network' : 'single';
				// 1.2 wrote a Boolean element; an empty or false one means unchecked.
				if (!in_array($values['noexpand'] ?? '', ['', '0', 'false'], true)) $row['noexpand'] = 'yes';
			}
			if (($values['subnet_bits'] ?? '') !== '' && ($row['type'] ?? '') !== 'single') $row['subnet_bits'] = $values['subnet_bits'];
			if (($values['descr'] ?? '') !== '') $row['description'] = $values['descr'];
			$rows[] = $row;
		}
		return self::normalize($rows);
	}

	/** A row without its CARP password. */
	public static function shown(array $row): array {
		return array_diff_key($row, ['password' => true]);
	}

	/** @return array<string,VirtualIp> */
	private static function carp(array $rows): array {
		$parents = [];
		foreach ($rows as $row) {
			if (($row['mode'] ?? '') === 'carp') {
				$parents[$row['id']] = VirtualIp::fromFields($row);
			}
		}
		return $parents;
	}

	private static function normalize(array $rows): array {
		if (!array_is_list($rows) || count($rows) > self::MAX) throw new InvalidField('addresses', 'Supply at most 64 virtual IPs.');
		$ids = $addresses = $groups = [];
		$parents = self::carp(array_values(array_filter($rows, is_array(...))));
		foreach ($rows as $row) {
			if (!is_array($row)) throw new InvalidField('addresses', 'Each entry must be a virtual IP.');
			$vip = VirtualIp::fromFields($row);
			if (isset($ids[$vip->id]) || isset($addresses[$vip->address])) throw new InvalidField('address', 'Every virtual IP and identifier must be unique.');
			if ($vip->mode === 'carp') {
				$group = $vip->vhid . '@' . $vip->role;
				if (isset($groups[$group])) throw new InvalidField('vhid', "VHID {$vip->vhid} is already in use on this interface. Pick a unique number.");
				$groups[$group] = true;
			}
			if (($parent = VirtualIp::parentId($vip->role)) !== null && !isset($parents[$parent])) {
				throw new InvalidField('role', 'An IP Alias still uses a CARP virtual IP that is not in the list.');
			}
			$ids[$vip->id] = $vip->fields();
			$addresses[$vip->address] = true;
		}
		return array_values($ids);
	}

	/** The addresses the firewall configures itself (IP Alias and CARP), by identifier. */
	public static function approvedLinks(DOMDocument $doc, array $rows): array {
		$map = [];
		$parents = self::carp($rows) + self::carp(self::entries($doc));
		foreach ($rows as $row) {
			$vip = VirtualIp::fromFields($row);
			if ($vip->mode !== 'ipalias' && $vip->mode !== 'carp') continue;
			$map[$vip->id] = $vip->bind($doc, $parents);
			if (!str_contains($vip->address, ':')) {
				$dhcp ??= ScopeSettings::all($doc);
				($dhcp[$map[$vip->id]['role']] ?? null)?->requireFreeAddress($vip->address);
			}
		}
		ksort($map, SORT_STRING);
		return $map;
	}

	/** A newly local address must not capture the target of an authorized translation. */
	public static function requireNatTargets(array $links, array $forwards, ?OneToOnePolicy $oneToOne): void {
		$targets = array_column(array_filter($forwards, static fn(array $row): bool => !isset($row['filter'])), 'target');
		foreach ($links as $link) {
			if (str_contains($link['address'], ':')) continue;
			if (in_array($link['address'], $targets, true)) throw new InvalidField('address', 'A port forward routes to this address as a LAN host.');
			$oneToOne?->requireLocalAddress($link['device'], $link['address']);
		}
	}

	/** Addresses services and translations may use (IP Alias and CARP), without secrets. */
	public static function choices(DOMDocument $doc, ?string $role = null, ?int $family = null): array {
		$rows = self::entries($doc);
		$parents = self::carp($rows);
		$choices = [];
		foreach ($rows as $row) {
			if (!in_array($row['mode'] ?? 'ipalias', ['ipalias', 'carp'], true)) continue;
			$parent = VirtualIp::parentId($row['role']);
			// An alias on a CARP parent belongs to the parent's interface.
			if ($parent !== null) $row['role'] = $parents[$parent]->role;
			if (($role === null || $role === $row['role']) && ($family === null || $family === (str_contains($row['address'], ':') ? 6 : 4))) {
				$choices[$row['id']] = self::shown($row);
			}
		}
		return $choices;
	}

	/**
	 * The Proxy ARP plan: interface device => the `address/bits` blocks choparp answers for, in saved order.
	 * @return array<string,list<string>>
	 */
	public static function proxyArp(DOMDocument $doc): array {
		$plan = [];
		foreach (self::entries($doc) as $row) {
			$vip = VirtualIp::fromFields($row);
			if ($vip->mode !== 'proxyarp') continue;
			$plan[\FreeSense\Network\Interfaces\InterfaceBinding::forRole($doc, $vip->role)->device][] = $vip->cidr();
		}
		ksort($plan, SORT_STRING);
		return $plan;
	}

	public static function draft(DOMDocument $doc): array {
		$rows = self::entries($doc);
		$fields = [];
		foreach (
			(new DOMXPath($doc))
			->query(
			'/freesense/interfaces/*/*[self::enable or self::disabled or self::if or self::device or self::ipaddr or self::subnet or self::upstream4 or self::ipaddrv6 or self::subnetv6 or self::upstream6] | /freesense/routing6 | /freesense/virtualip_carp_maintenancemode') as $node) {
			$fields[] = [$node->parentNode->nodeName, $node->nodeName, $node->textContent];
		}
		return ['revision'=>hash('sha256', "freesense-virtual-ips-v2\n" . json_encode([$rows,$fields], JSON_THROW_ON_ERROR)), 'addresses'=>$rows];
	}

	/** Settings outside the list that name a virtual IP as `_vip<id>`: they keep it from being removed or changing its type. */
	private static function requireUnreferenced(DOMDocument $doc, array $old, array $next): void {
		$kept = array_column($next, null, 'id');
		foreach ($old as $row) {
			$mode = $kept[$row['id']]['mode'] ?? ($kept[$row['id']] ?? null ? 'ipalias' : null);
			if ($mode !== null && in_array($mode, ['ipalias', 'carp'], true)) continue;
			$name = VirtualIp::PARENT . $row['id'];
			foreach ((new DOMXPath($doc))->query('/freesense/*[local-name() != "virtualip"]//*[not(*)]') as $node) {
				// Interface lists (DNS Resolver) name it among comma separated members.
				if (!in_array($name, array_map(trim(...), explode(',', $node->textContent)), true)) continue;
				for ($section = $node; $section->parentNode !== $doc->documentElement; $section = $section->parentNode);
				throw new InvalidField('addresses', "This virtual IP cannot be removed: it is still used by the {$section->nodeName} settings.");
			}
		}
	}

	public static function replace(DOMDocument $doc, string $revision, array $rows): array {
		$old = self::draft($doc);
		if ($old['revision'] !== $revision) throw new DomainException('Virtual IPs or interface assignments changed. Refresh before saving.');
		$rows = self::normalize($rows);
		$links = self::approvedLinks($doc, $rows);
		if ($links) self::requireNatTargets($links, PortForwards::draft($doc)['forwards'], OneToOneMappings::active($doc));
		self::requireUnreferenced($doc, $old['addresses'], $rows);
		$parents = self::carp($rows);
		$usable = [];
		foreach ($rows as $row) {
			if (!in_array($row['mode'] ?? 'ipalias', ['ipalias', 'carp'], true)) continue;
			$parent = VirtualIp::parentId($row['role']);
			$usable[] = self::shown($parent === null ? $row : ['role' => $parents[$parent]->role] + $row);
		}
		PortForwards::requirePublicIps($doc, $usable);
		GatewayGroups::requireVirtualIps($doc, $usable);
		if ($rows === $old['addresses']) return $old;
		$stored = self::elements($doc);
		$replacement = $doc->createElement('virtualip');
		foreach ($rows as $row) {
			$node = $replacement->appendChild($doc->createElement('vip'));
			$row += ['mode' => 'ipalias', 'type' => 'single'];
			if ($row['type'] === 'single' && !isset($row['subnet_bits'])) $row['subnet_bits'] = str_contains($row['address'], ':') ? '128' : '32';
			foreach (self::ELEMENTS as $field => $element) {
				if (isset($row[$field])) {
					$node->appendChild($doc->createElement($element))->appendChild($doc->createTextNode((string)$row[$field]));
				}
			}
			// Elements of the saved entry this release does not read stay with it.
			foreach (isset($stored[$row['id']]) ? XmlFields::elements($stored[$row['id']]) : [] as $other) {
				if (!in_array($other->tagName, self::ELEMENTS, true)) $node->appendChild($other->cloneNode(true));
			}
		}
		$section = self::section($doc);
		if ($section === null) $doc->documentElement->appendChild($replacement);
		else $section->parentNode->replaceChild($replacement, $section);
		return self::draft($doc);
	}
}
