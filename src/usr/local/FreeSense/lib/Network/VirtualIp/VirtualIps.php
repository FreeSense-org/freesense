<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\VirtualIp;

use FreeSense\Network\Gateways\GatewayGroups;
use FreeSense\Network\Interfaces\InterfaceBinding;
use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Config\XmlFields;
use FreeSense\Dhcp\LanSettings;
use FreeSense\Firewall\Nat\PortForwards;
use FreeSense\Firewall\Nat\OneToOneMappings;
use FreeSense\Firewall\Nat\OneToOnePolicy;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

final class VirtualIps {
	public const int MAX = 64;

	private static function section(DOMDocument $doc): ?DOMElement {
		$nodes = (new DOMXPath($doc))->query('/freesense/*[local-name()="virtual_ips"]');
		if ($nodes->length > 1) throw new InvalidArgumentException('Expected one virtual IP catalog.');
		return $nodes->item(0);
	}

	public static function entries(DOMDocument $doc): array {
		$section = self::section($doc);
		$rows = [];
		foreach ($section === null ? [] : XmlFields::elements($section) as $node) {
			if ($node->tagName !== 'ip_alias' || count($rows) >= self::MAX) throw new InvalidArgumentException('Unexpected virtual IP entry.');
			$fields = [];
			foreach (XmlFields::elements($node) as $field) {
				if (array_key_exists($field->tagName, $fields)) throw new InvalidArgumentException('Repeated IP Alias field.');
				$fields[$field->tagName] = XmlFields::text($field);
			}
			$rows[] = $fields;
		}
		return self::normalize($rows);
	}

	private static function normalize(array $rows): array {
		if (!array_is_list($rows) || count($rows) > self::MAX) throw new InvalidField('addresses', 'Supply at most 64 virtual IPs.');
		$ids = $addresses = [];
		foreach ($rows as $row) {
			if (!is_array($row)) throw new InvalidField('addresses', 'Each entry must be an IP Alias.');
			$vip = VirtualIp::fromFields($row);
			if (isset($ids[$vip->id]) || isset($addresses[$vip->address])) throw new InvalidField('address', 'Every virtual IP and identifier must be unique.');
			$ids[$vip->id] = $vip->fields();
			$addresses[$vip->address] = true;
		}
		return array_values($ids);
	}

	public static function approvedLinks(DOMDocument $doc, array $rows): array {
		$map = [];
		foreach ($rows as $row) {
			$vip = VirtualIp::fromFields($row);
			// Only IP Aliases are configured on an interface; Proxy ARP runs through ProxyArp, Other is not configured.
			if ($vip->mode !== 'ipalias') continue;
			$map[$vip->id] = $vip->bind($doc);
			if ($vip->role === 'lan' && !str_contains($vip->address, ':')) {
				$dhcp ??= LanSettings::fromDocument($doc);
				$dhcp->requireFreeAddress($vip->address);
			}
		}
		ksort($map, SORT_STRING);
		return $map;
	}

	/** A newly local address must not capture the target of an authorized translation. */
	public static function requireNatTargets(array $links, array $forwards, ?OneToOnePolicy $oneToOne): void {
		$targets = array_column($forwards, 'target');
		foreach ($links as $link) {
			if (str_contains($link['address'], ':')) continue;
			if (in_array($link['address'], $targets, true)) throw new InvalidField('address', 'A port forward routes to this address as a LAN host.');
			$oneToOne?->requireLocalAddress($link['device'], $link['address']);
		}
	}

	public static function choices(DOMDocument $doc, ?string $role = null, ?int $family = null): array {
		$choices = [];
		foreach (self::entries($doc) as $row) {
			if (($row['mode'] ?? 'ipalias') !== 'ipalias') continue;
			if (($role === null || $role === $row['role']) && ($family === null || $family === (str_contains($row['address'], ':') ? 6 : 4))) {
				$choices[$row['id']] = $row;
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
			$plan[InterfaceBinding::forRole($doc, $vip->role)->device][] = $vip->cidr();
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
			'/freesense/interfaces/*/*[self::enable or self::disabled or self::if or self::device or self::ipaddr or self::subnet or self::upstream4 or self::ipaddrv6 or self::subnetv6 or self::upstream6] | /freesense/routing6') as $node) {
			$fields[] = [$node->parentNode->nodeName, $node->nodeName, $node->textContent];
		}
		return ['revision'=>hash('sha256', "freesense-virtual-ips-v1\n" . json_encode([$rows,$fields], JSON_THROW_ON_ERROR)), 'addresses'=>$rows];
	}

	public static function replace(DOMDocument $doc, string $revision, array $rows): array {
		$old = self::draft($doc);
		if ($old['revision'] !== $revision) throw new DomainException('Virtual IPs or interface assignments changed. Refresh before saving.');
		$rows = self::normalize($rows);
		$links = self::approvedLinks($doc, $rows);
		if ($links) self::requireNatTargets($links, PortForwards::draft($doc)['forwards'], OneToOneMappings::active($doc));
		$aliases = array_values(array_filter($rows, static fn(array $row): bool => ($row['mode'] ?? 'ipalias') === 'ipalias'));
		PortForwards::requirePublicIps($doc, $aliases);
		GatewayGroups::requireVirtualIps($doc, $aliases);
		if ($rows === $old['addresses']) return $old;
		$section = self::section($doc);
		$replacement = $doc->createElement('virtual_ips');
		foreach ($rows as $row) {
			$node = $replacement->appendChild($doc->createElement('ip_alias'));
			foreach ($row as $name => $value) {
				$node->appendChild($doc->createElement($name))->appendChild($doc->createTextNode($value));
			}
		}
		if ($section === null) $doc->documentElement->appendChild($replacement);
		else $section->parentNode->replaceChild($replacement, $section);
		return self::draft($doc);
	}
}
