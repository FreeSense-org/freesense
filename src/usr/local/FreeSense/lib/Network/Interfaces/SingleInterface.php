<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Interfaces;

use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Firewall\DefaultPolicy;
use InvalidArgumentException;

/**
 * Turn a configuration into a single-interface appliance (ApplianceTopology), as the 1.2 console assignment did without a
 * LAN: the WAN is the only interface, and the LAN, the optional interfaces, their DHCP servers, NAT and the shaper go.
 * Rules that name a removed interface are kept but disabled (the default LAN rules are removed). Anything else that refers
 * to a removed interface has to be deleted first. Pure DOM: call inside the configuration write lock.
 */
final class SingleInterface {
	/** Settings of the old WAN record that still apply; Reserved "private networks" goes, as in 1.2. */
	private const array KEPT = ['descr', 'blockbogons', 'spoofmac', 'mtu', 'mss', 'media', 'mediaopt'];
	private const array SECTIONS = ['nat', 'port_forwards', 'one_to_one', 'shaper', 'dnshaper', 'ezshaper', 'lan_management'];
	/** Areas of InterfaceUsage that apply() handles itself. */
	private const array HANDLED = ['Firewall rules', 'Port forwards', '1:1 NAT', 'Outbound NAT', 'Virtual IPs', 'DHCP server', 'DHCPv6 server',
		'DNS Resolver', 'LAN management access'];

	/**
	 * What switching removes or disables, for the operator to confirm.
	 * @return list<string>
	 */
	public static function removes(DOMDocument $doc): array {
		$path = new DOMXPath($doc);
		$lines = [];
		foreach (self::others($doc) as $role) {
			$lines[] = strtoupper($role) . ' interface';
		}
		foreach (self::SECTIONS as $section) {
			if ($path->query("/freesense/$section/*")->length > 0) {
				$lines[] = match ($section) {
					'nat' => 'Outbound NAT', 'port_forwards' => 'Port forwards', 'one_to_one' => '1:1 NAT',
					'lan_management' => 'LAN management access', default => 'Traffic shaper',
				};
			}
		}
		foreach (self::others($doc) as $role) {
			foreach (['dhcpd' => 'DHCP server', 'dhcpdv6' => 'DHCPv6 server'] as $section => $label) {
				if ($path->query("/freesense/$section/$role")->length > 0) {
					$lines[] = "$label of " . strtoupper($role);
				}
			}
		}
		if (self::others($doc) !== [] && $path->query('/freesense/firewall/rule')->length > 0) {
			$lines[] = 'Firewall rules of the removed interfaces are disabled';
		}
		return array_values(array_unique($lines));
	}

	/**
	 * @param string $address `dhcp` or an IPv4 address with a prefix
	 * @param ?string $gateway optional, only with a static address
	 */
	public static function apply(DOMDocument $doc, string $device, string $address, ?string $gateway = null): void {
		if (!InterfaceBinding::validDevice($device)) {
			throw new InvalidArgumentException('Select a valid network device.');
		}
		[$address, $prefix] = LanAddress::parse($address);
		$gateway = $gateway === '' ? null : $gateway;
		if ($gateway !== null) {
			if ($prefix === null) {
				throw new InvalidArgumentException('DHCP obtains the default gateway from its lease.');
			}
			WanAddress::checkGateway($address, $prefix, $gateway);
		}
		$path = new DOMXPath($doc);
		$removed = self::others($doc);
		$blocking = [];
		$usage = new InterfaceUsage();
		foreach ($removed as $role) {
			foreach ($usage->of($doc, $role) as $use) {
				if (!in_array($use['area'], self::HANDLED, true)) {
					$blocking[$use['area']] = true;
				}
			}
		}
		if ($blocking !== []) {
			throw new DomainException('Delete these first, they use an interface that would be removed: ' . implode(', ', array_keys($blocking)) . '.');
		}
		$interfaces = $path->query('/freesense/interfaces')->item(0)
			?? $doc->documentElement->appendChild($doc->createElement('interfaces'));
		$old = $path->query('./wan', $interfaces)->item(0);
		$wan = $doc->createElement('wan');
		$wan->appendChild($doc->createElement('enable'));
		$wan->appendChild($doc->createElement(ApplianceTopology::MARKER));
		$wan->appendChild($doc->createElement('if'))->textContent = $device;
		$wan->appendChild($doc->createElement('ipaddr'))->textContent = $address;
		if ($prefix !== null) {
			$wan->appendChild($doc->createElement('subnet'))->textContent = $prefix;
		}
		if ($prefix === null || $gateway !== null) {
			$wan->appendChild($doc->createElement('upstream4'))->textContent = $gateway ?? 'dhcp';
		}
		foreach ($old instanceof DOMElement ? iterator_to_array($old->childNodes) : [] as $child) {
			if ($child instanceof DOMElement && (in_array($child->tagName, self::KEPT, true)
				|| ($child->tagName === 'ipaddrv6' && in_array($child->textContent, ['dhcp6', 'slaac'], true)))) {
				$wan->appendChild($child);
			}
		}
		while ($interfaces->firstChild !== null) {
			$interfaces->removeChild($interfaces->firstChild);
		}
		$interfaces->appendChild($wan);
		self::rules($doc, $removed);
		foreach ($removed as $role) {
			self::drop($doc, "/freesense/dhcpd/$role | /freesense/dhcpdv6/$role | /freesense/virtualip/vip[interface='$role']");
		}
		foreach (self::SECTIONS as $section) {
			self::drop($doc, "/freesense/$section");
		}
		foreach (['active_interface', 'outgoing_interface'] as $field) {
			foreach ($path->query("/freesense/unbound/$field") as $node) {
				$list = array_diff(explode(',', trim($node->textContent)), $removed, ['']);
				$node->textContent = implode(',', $list === [] ? ['lo0'] : $list);
			}
		}
		// The 1.2 console re-enabled the anti-lockout rule after an address change: without it nothing passes management here.
		self::drop($doc, '/freesense/system/webgui/noantilockout');
	}

	/** @return list<string> every configured interface role but the WAN */
	private static function others(DOMDocument $doc): array {
		$roles = [];
		foreach ((new DOMXPath($doc))->query('/freesense/interfaces/*') as $element) {
			if ($element->nodeName !== 'wan') {
				$roles[] = $element->nodeName;
			}
		}
		return $roles;
	}

	/** @param list<string> $removed */
	private static function rules(DOMDocument $doc, array $removed): void {
		if ($removed === []) {
			return;
		}
		foreach (iterator_to_array((new DOMXPath($doc))->query('/freesense/firewall/rule')) as $rule) {
			$floating = $rule->getAttribute('traffic') === 'floating';
			$named = $floating ? explode(',', $rule->getAttribute('interfaces')) : [$rule->getAttribute('interface') ?: 'lan'];
			foreach (['source', 'destination'] as $side) {
				if (preg_match('/\A(?:network|address):([a-z0-9]+)\z/', $rule->getAttribute($side), $match) === 1) {
					$named[] = $match[1];
				}
			}
			if (array_intersect($named, $removed) === []) {
				continue;
			}
			if (in_array($rule->getAttribute('description'), [DefaultPolicy::LAN_IPV4, DefaultPolicy::LAN_IPV6], true)) {
				$rule->parentNode->removeChild($rule);
			} else {
				$rule->setAttribute('enabled', 'false');
				if ($floating) {
					// A saved floating rule names assigned interfaces only, also while it is off.
					$kept = array_diff(explode(',', $rule->getAttribute('interfaces')), $removed, ['']);
					$rule->setAttribute('interfaces', implode(',', $kept === [] ? ['wan'] : $kept));
				}
			}
		}
	}

	private static function drop(DOMDocument $doc, string $query): void {
		foreach (iterator_to_array((new DOMXPath($doc))->query($query)) as $node) {
			$node->parentNode->removeChild($node);
		}
	}
}
