<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Gateways;

use FreeSense\Network\Dhcp6\Dhcp6ClientSettings;
use FreeSense\Network\Dhcp6\Dhcp6Lease;
use FreeSense\Network\Interfaces\StfTunnel;
use FreeSense\Network\Routing\RoutingLinks;
use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Config\XmlFields;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * The pinned default gateway choice, /gateways/defaultgw4 and defaultgw6. An empty choice is Automatic and writes no element.
 * A choice is the name of an enabled gateway or of a gateway group whose members all use the family.
 */
final class DefaultGatewaySelection {
	public const array KEYS = [4=>'defaultgw4', 6=>'defaultgw6'];

	private static function container(DOMDocument $doc): ?DOMElement {
		$nodes = (new DOMXPath($doc))->query('/freesense/*[local-name()="gateways"]');
		if ($nodes->length > 1) throw new InvalidArgumentException('Duplicate gateway selection section.');
		return $nodes->item(0);
	}

	/** The saved choices; an unsaved family is Automatic (an empty string). */
	public static function read(DOMDocument $doc): array {
		$result = ['defaultgw4'=>'','defaultgw6'=>''];
		$container = self::container($doc);
		foreach ($container === null ? [] : XmlFields::elements($container) as $node) {
			if (isset($result[$node->tagName])) $result[$node->tagName] = XmlFields::text($node);
		}
		return $result;
	}

	/** Names which can be chosen for a family, in display order: enabled gateways, then gateway groups. */
	public static function choices(DOMDocument $doc, array $definitions, int $family): array {
		$families = ['wan4'=>4,'wan6'=>6];
		$names = [];
		foreach ((new DOMXPath($doc))->query('/freesense/interfaces/*') as $interface) {
			$families[$interface->nodeName . '4'] = 4;
			$families[$interface->nodeName . '6'] = 6;
		}
		foreach ($definitions['gateways'] as $row) {
			$familyOfRow = str_contains($row['address'],':') ? 6 : 4;
			$families[$row['id']] = $familyOfRow;
			if ($row['enabled'] && $familyOfRow === $family) $names[] = $row['name'];
		}
		if ($family === 6) {
			// The dynamic DHCPv6/SLAAC gateways (1.2 WAN_DHCP6, OPT1_SLAAC, ...), once their client has seen a router.
			foreach (RoutingLinks::dynamicIpv6($doc, new Dhcp6Lease()) as $role => $dynamic) {
				$families[$role . '6'] = 6;
				$names[] = $dynamic['gateway']['name'];
			}
		}
		foreach (GatewayGroups::entries($doc) as $group) {
			if ($group->members !== [] && array_all($group->members, static fn(array $m): bool => ($families[$m['gateway']] ?? null) === $family)) {
				$names[] = $group->name;
			}
		}
		return $names;
	}

	/** Validate a requested selection against the current catalog. */
	public static function normalize(DOMDocument $doc, array $definitions, array $input): array {
		$stored = self::read($doc);
		$selection = [];
		foreach (self::KEYS as $family=>$key) {
			$value = array_key_exists($key,$input) ? $input[$key] : $stored[$key];
			if (!is_string($value)) throw new InvalidField($key,'Choose a gateway, a gateway group or Automatic.');
			if ($value !== '' && !in_array($value, self::choices($doc,$definitions,$family), true)) {
				throw new InvalidField($key,'Choose an enabled gateway or a gateway group of this address family.');
			}
			if ($value !== '' && $family === 4 && self::dhcpOwnsIpv4($doc)) {
				throw new InvalidField($key,'A DHCP client owns the IPv4 default route. Keep Automatic, or give the interface a static address first.');
			}
			$selection[$key] = $value;
		}
		return $selection;
	}

	/** A selected gateway must stay enabled and keep its name while the selection refers to it. */
	public static function requireUnused(DOMDocument $doc, string $name, string $field): void {
		if (in_array($name, self::read($doc), true)) {
			throw new InvalidField($field,'This gateway is the selected default gateway. Choose another default first.');
		}
	}

	/** A gateway group selected as the default gateway cannot be removed. */
	public static function requireGroupUnused(DOMDocument $doc, string $name, string $field): void {
		if (in_array($name, self::read($doc), true)) {
			throw new InvalidField($field,'This gateway group is the selected default gateway. Choose another default first.');
		}
	}

	/** A DHCP client installs its own IPv4 default route (the WAN lease, or any interface addressed by DHCP). */
	public static function dhcpOwnsIpv4(DOMDocument $doc): bool {
		return (new DOMXPath($doc))->query('/freesense/interfaces/wan/upstream4[normalize-space(.)="dhcp"]'
			. ' | /freesense/interfaces/*/ipaddr[translate(normalize-space(.),"DHCP","dhcp")="dhcp"]')->length > 0;
	}

	/**
	 * The selection of one family when it names a saved gateway or gateway group, null for Automatic. XPath only, so the
	 * interface address owners can call it without resolving routing links. Any other name (a pinned dynamic gateway such as
	 * WAN_DHCP, for example) belongs to no 2.0 owner and is refused.
	 */
	public static function owned(DOMDocument $doc, int $family): ?string {
		$name = self::read($doc)[self::KEYS[$family]];
		if ($name === '') return null;
		foreach ((new DOMXPath($doc))->query('/freesense/static_routing/gateway/name | /freesense/gateway_groups/group/name') as $node) {
			if ($node->textContent === $name) return $name;
		}
		if ($family === 6 && in_array($name, self::dynamicNames($doc), true)) return $name;
		throw new InvalidArgumentException('Another IPv' . $family . ' default gateway selection is configured.');
	}

	/**
	 * The names the dynamic IPv6 gateways of the saved DHCPv6/SLAAC interfaces carry (XPath only, no lease needed), so a
	 * saved selection of one stays owned while its client waits for a router.
	 * @return list<string>
	 */
	public static function dynamicNames(DOMDocument $doc): array {
		return [...array_map(static fn(Dhcp6ClientSettings $c): string => strtoupper($c->role) . ($c->mode === 'slaac' ? '_SLAAC' : '_DHCP6'),
			Dhcp6ClientSettings::fromDocument($doc)),
			...array_map(static fn(array $t): string => strtoupper($t['role']) . '_' . strtoupper($t['type']), StfTunnel::fromDocument($doc))];
	}

	public static function write(DOMDocument $doc, array $selection): void {
		$container = self::container($doc);
		foreach ($container === null ? [] : XmlFields::elements($container) as $node) {
			if (isset($selection[$node->tagName])) $container->removeChild($node);
		}
		foreach ($selection as $key=>$value) {
			if ($value === '') continue;
			if ($container === null) $container = $doc->documentElement->appendChild($doc->createElement('gateways'));
			$container->appendChild($doc->createElement($key))->appendChild($doc->createTextNode($value));
		}
		if ($container !== null && !$container->hasChildNodes()) $container->parentNode->removeChild($container);
	}
}
