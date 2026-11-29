<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Interfaces;

use DOMDocument;
use DOMElement;
use DOMXPath;

/**
 * Where a configured interface (WAN, LAN, OPTn) is referenced outside its own assignment record. Deleting or disabling an
 * interface that is in use would leave rules, DHCP servers, routes or groups pointing at a role that cannot be resolved,
 * so the assignment editor refuses and names the owners instead.
 */
final class InterfaceUsage {
	/** Top-level configuration sections and the label an operator knows them by. Unlisted sections use their own name. */
	private const array AREAS = [
		'firewall' => 'Firewall rules', 'port_forwards' => 'Port forwards', 'one_to_one' => '1:1 NAT', 'nat' => 'Outbound NAT',
		'virtualip' => 'Virtual IPs', 'static_routing' => 'Gateways and static routes', 'gateway_groups' => 'Gateway groups',
		'interface_groups' => 'Interface groups', 'bridges' => 'Bridges', 'gifs' => 'GIF tunnels',
		'gres' => 'GRE tunnels', 'vxlans' => 'VXLAN tunnels', 'dhcpd' => 'DHCP server', 'dhcpdv6' => 'DHCPv6 server', 'unbound' => 'DNS Resolver',
		'dnsmasq' => 'DNS Forwarder', 'routing6' => 'IPv6 routing', 'lan_management' => 'LAN management access',
	];
	/** Element and attribute names that hold an interface role or a list of roles. */
	private const array CARRIERS = ['interface', 'interfaces', 'role', 'member', 'members', 'source', 'destination', 'active_interface',
		'outgoing_interface', 'network_interface', 'gateway', 'hop'];

	/** @return list<array{area:string,count:int}> the sections referring to the role, in configuration order */
	public function of(DOMDocument $doc, string $role): array {
		$found = [];
		$note = static function (string $section) use (&$found): void {
			$found[$section] = ($found[$section] ?? 0) + 1;
		};
		$path = new DOMXPath($doc);
		foreach ($path->query('/freesense/*') as $section) {
			if (!$section instanceof DOMElement || $section->tagName === 'interfaces') {
				continue;
			}
			if (in_array($section->tagName, ['dhcpd', 'dhcpdv6'], true)) {
				foreach ($section->childNodes as $child) {
					if ($child instanceof DOMElement && $child->tagName === $role) {
						$note($section->tagName);
					}
				}
				continue;
			}
			foreach ($path->query('descendant-or-self::*', $section) as $element) {
				if (!$element instanceof DOMElement) {
					continue;
				}
				if (self::carries($element, $role)) {
					$note($section->tagName);
				}
			}
		}
		// A tunnel names its parent interface `if`.
		foreach (['gifs' => 'gif', 'gres' => 'gre', 'vxlans' => 'vxlan'] as $section => $entry) {
			foreach ($path->query("/freesense/$section/$entry/if") as $parent) {
				if (trim($parent->textContent) === $role) {
					$note($section);
				}
			}
		}
		foreach ($path->query('/freesense/interfaces/*[track6-interface]') as $other) {
			if ($other instanceof DOMElement && $other->tagName !== $role && trim($path->evaluate('string(track6-interface)', $other)) === $role) {
				$note('interfaces');
			}
		}
		$rows = [];
		foreach ($found as $section => $count) {
			$rows[] = ['area' => $section === 'interfaces' ? 'Tracked by another interface' : (self::AREAS[$section] ?? $section), 'count' => $count];
		}
		return $rows;
	}

	private static function carries(DOMElement $element, string $role): bool {
		foreach (self::CARRIERS as $name) {
			if ($element->hasAttribute($name) && self::lists($element->getAttribute($name), $role)) {
				return true;
			}
		}
		if (in_array($element->tagName, self::CARRIERS, true) && $element->childElementCount === 0 && self::lists($element->textContent, $role)) {
			return true;
		}
		return false;
	}

	/** Whether a comma, space or slash separated value names the role as one of its parts. */
	private static function lists(string $value, string $role): bool {
		return in_array($role, preg_split('~[,\s|/]+~', trim($value)) ?: [], true);
	}
}
